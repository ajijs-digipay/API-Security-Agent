from typing import Any
import httpx

from ..config import settings


def check_zap_health() -> dict[str, Any]:
    if not settings.zap_base_url:
        return {
            "configured": False,
            "connected": False,
            "status": "Not Configured (Built-in HTTP Security Engine Active)",
            "version": None,
        }
    try:
        params = {"apikey": settings.zap_api_key} if settings.zap_api_key else {}
        resp = httpx.get(
            f"{settings.zap_base_url.rstrip('/')}/JSON/core/view/version/",
            params=params,
            timeout=1.0,
        )
        if resp.status_code == 200:
            return {
                "configured": True,
                "connected": True,
                "status": "Connected",
                "version": resp.json().get("version"),
            }
        return {
            "configured": True,
            "connected": False,
            "status": f"Unreachable (HTTP {resp.status_code})",
            "version": None,
        }
    except Exception as exc:
        return {
            "configured": True,
            "connected": False,
            "status": f"Offline ({type(exc).__name__})",
            "version": None,
        }


def trigger_zap_passive_probe(target_url: str) -> dict[str, Any]:
    health = check_zap_health()
    if not health["connected"]:
        return {"used": False, "reason": health["status"], "alerts": []}
    try:
        params: dict[str, Any] = {"url": target_url}
        if settings.zap_api_key:
            params["apikey"] = settings.zap_api_key
        httpx.get(f"{settings.zap_base_url.rstrip('/')}/JSON/core/action/accessUrl/", params=params, timeout=5.0)
        alerts_resp = httpx.get(
            f"{settings.zap_base_url.rstrip('/')}/JSON/core/view/alerts/",
            params={"baseurl": target_url, **({"apikey": settings.zap_api_key} if settings.zap_api_key else {})},
            timeout=5.0,
        )
        alerts = alerts_resp.json().get("alerts", []) if alerts_resp.status_code == 200 else []
        return {"used": True, "reason": "OK", "alerts": alerts[:25]}
    except Exception as exc:
        return {"used": False, "reason": str(exc), "alerts": []}
