import json
import threading
import time
from collections.abc import Callable
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import httpx
from playwright.sync_api import Request, Route, sync_playwright


def _redact_url(raw_url: str) -> str:
    parsed = urlparse(raw_url)
    query = urlencode([
        (key, "[REDACTED]" if key.lower() in {
            "access_token", "authorization", "code", "password", "refresh_token",
            "secret", "session", "token",
        } else value)
        for key, value in parse_qsl(parsed.query, keep_blank_values=True)
    ])
    path = parsed.path
    parts = path.split("/")
    for index, part in enumerate(parts):
        if part and (
            part.isdigit()
            or (len(part) >= 32 and all(character in "0123456789abcdefABCDEF-" for character in part))
        ):
            parts[index] = "[REDACTED]"
    return urlunparse((parsed.scheme, parsed.netloc, "/".join(parts), parsed.params, query, ""))


def _json_schema(value: object) -> dict:
    if isinstance(value, dict):
        return {
            "type": "object",
            "properties": {str(key): _json_schema(item) for key, item in value.items()},
        }
    if isinstance(value, list):
        return {
            "type": "array",
            "items": _json_schema(value[0]) if value else {"type": "unknown"},
        }
    if isinstance(value, bool):
        return {"type": "boolean"}
    if isinstance(value, int):
        return {"type": "integer"}
    if isinstance(value, float):
        return {"type": "number"}
    if isinstance(value, str):
        return {"type": "string"}
    return {"type": "unknown"}


def _request_payload(request: Request) -> dict:
    post_data = request.post_data
    if not post_data:
        return {}
    try:
        parsed = json.loads(post_data)
        return parsed if isinstance(parsed, dict) else {"value": parsed}
    except (json.JSONDecodeError, TypeError):
        return {"raw": "[NON-JSON PAYLOAD]"}


def _query_params(request: Request) -> list[dict[str, str]]:
    return [
        {"key": key, "value": "[REDACTED]" if key.lower() in {
            "access_token", "authorization", "code", "password", "refresh_token",
            "secret", "session", "token",
        } else value}
        for key, value in parse_qsl(urlparse(request.url).query, keep_blank_values=True)
    ]


def _authentication(headers: dict[str, str]) -> str:
    authorization = headers.get("authorization", "")
    if authorization.lower().startswith("bearer "):
        return "Bearer"
    if authorization.lower().startswith("basic "):
        return "Basic"
    if authorization:
        return "Authorization Header"
    if "cookie" in headers:
        return "Cookie"
    if "x-api-key" in headers or "api-key" in headers:
        return "API Key"
    return "Unknown"


class BrowserRecordingController:
    def __init__(
        self,
        session_id: int,
        target_url: str,
        capture_base_url: str,
        actor_username: str,
        actor_role: str,
    ):
        self.session_id = session_id
        self.target_url = target_url
        self.capture_base_url = capture_base_url.rstrip("/")
        self.actor_username = actor_username
        self.actor_role = actor_role
        self.stop_event = threading.Event()
        self.thread = threading.Thread(
            target=self._run,
            name=f"browser-recording-{session_id}",
            daemon=True,
        )

    def start(self) -> None:
        self.thread.start()

    def stop(self) -> None:
        self.stop_event.set()
        if self.thread.is_alive():
            self.thread.join(timeout=5)

    def _post(self, path: str, payload: dict) -> None:
        try:
            response = httpx.post(
                f"{self.capture_base_url}{path}",
                json=payload,
                headers={
                    "X-Digipay-User": self.actor_username,
                    "X-Digipay-Role": self.actor_role,
                },
                timeout=5.0,
            )
            response.raise_for_status()
        except httpx.HTTPError:
            return

    def _capture(self, payload: dict) -> None:
        self._post(f"/api/recording-sessions/{self.session_id}/capture", payload)

    def _mark_failed(self, error: str) -> None:
        self._post(
            f"/api/recording-sessions/{self.session_id}/browser-status",
            {"status": "Failed", "errors": [error]},
        )

    def _run(self) -> None:
        browser = None
        try:
            with sync_playwright() as playwright:
                try:
                    browser = playwright.chromium.launch(headless=False, channel="msedge")
                except Exception:
                    browser = playwright.chromium.launch(headless=False)
                context = browser.new_context()
                target_host = urlparse(self.target_url).hostname or ""
                allowed_host: Callable[[str], bool] = lambda host: (
                    host == target_host or host.endswith(f".{target_host}")
                )

                def scope_route(route: Route) -> None:
                    host = urlparse(route.request.url).hostname or ""
                    if allowed_host(host):
                        route.continue_()
                    else:
                        route.abort("blockedbyclient")

                context.route("**/*", scope_route)
                page = context.new_page()
                captured_pages: set[str] = set()

                def capture_page(frame_url: str) -> None:
                    if not frame_url or frame_url.startswith(("about:", "data:", "blob:", "javascript:")):
                        return
                    redacted_url = _redact_url(frame_url)
                    if redacted_url in captured_pages:
                        return
                    captured_pages.add(redacted_url)
                    title = page.title() if page else ""
                    path = urlparse(frame_url).path
                    page_name = title or path.rsplit("/", 1)[-1] or "Application"
                    self._capture({
                        "pages": [{
                            "page_name": page_name,
                            "module_name": "Unassigned",
                            "url": redacted_url,
                            "title": title,
                            "navigation_event": "browser-navigation",
                        }],
                    })

                def on_frame_navigated(frame) -> None:
                    if frame == page.main_frame:
                        capture_page(frame.url)

                def on_response(response) -> None:
                    request = response.request
                    try:
                        content_type = response.headers.get("content-type", "").lower()
                    except Exception:
                        content_type = ""
                    if (
                        request.resource_type not in ("xhr", "fetch")
                        and "/api/" not in request.url.lower()
                        and "application/json" not in content_type
                    ):
                        return
                    try:
                        headers = request.all_headers()
                    except Exception:
                        headers = {}
                    try:
                        response_headers = response.all_headers()
                    except Exception:
                        response_headers = {}
                    try:
                        response_json = response.json()
                        response_schema = _json_schema(response_json)
                    except Exception:
                        response_schema = {"type": "non-json"}
                    source_page = _redact_url(page.url)
                    method = request.method.upper()
                    path = urlparse(request.url).path
                    self._capture({
                        "apis": [{
                            "api_name": f"{method} {path}",
                            "endpoint": _redact_url(request.url),
                            "method": method,
                            "request_headers": headers,
                            "query_params": _query_params(request),
                            "request_payload": _request_payload(request),
                            "response_status": response.status,
                            "response_headers": response_headers,
                            "response_schema": response_schema,
                            "authentication": _authentication(headers),
                            "source_page": source_page,
                        }],
                    })

                page.on("framenavigated", on_frame_navigated)
                page.on("response", on_response)
                page.goto(self.target_url, wait_until="domcontentloaded", timeout=30_000)
                capture_page(page.url)
                while not self.stop_event.is_set():
                    page.wait_for_timeout(250)
        except Exception as exc:
            if not self.stop_event.is_set():
                self._mark_failed(f"Browser recording failed: {exc}")
        finally:
            if browser:
                try:
                    browser.close()
                except Exception:
                    pass


class BrowserRecordingManager:
    def __init__(self) -> None:
        self._controllers: dict[int, BrowserRecordingController] = {}
        self._lock = threading.Lock()

    def start(
        self,
        session_id: int,
        target_url: str,
        capture_base_url: str,
        actor_username: str,
        actor_role: str,
    ) -> None:
        with self._lock:
            existing = self._controllers.get(session_id)
            if existing:
                existing.stop()
            controller = BrowserRecordingController(
                session_id,
                target_url,
                capture_base_url,
                actor_username,
                actor_role,
            )
            self._controllers[session_id] = controller
        controller.start()

    def stop(self, session_id: int) -> None:
        with self._lock:
            controller = self._controllers.pop(session_id, None)
        if controller:
            controller.stop()


browser_recording_manager = BrowserRecordingManager()
