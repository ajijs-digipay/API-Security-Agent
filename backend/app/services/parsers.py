import json
import re
from typing import Any
from urllib.parse import urlparse
import yaml


DIGIPAY_MODULES: list[tuple[str, str, tuple[str, ...]]] = [
    ("MOD-01", "User Onboarding", ("onboard", "register", "signup", "user", "profile", "otp", "auth", "login")),
    ("MOD-02", "Top-up Wallet", ("topup", "top-up", "wallet", "recharge", "fund", "deposit")),
    ("MOD-03", "Transfer", ("transfer", "p2p", "remit", "send")),
    ("MOD-04", "Payout", ("payout", "withdraw", "disburse", "settlement", "bank")),
    ("MOD-05", "Payment Request", ("payment-request", "payment_request", "invoice", "collect", "request-pay")),
    ("MOD-06", "Transaction Status & History", ("transaction", "txn", "history", "ledger", "statement", "status")),
    ("MOD-07", "KYC", ("kyc", "document", "identity", "pan", "aadhaar", "passport", "verify")),
]

DESTRUCTIVE_KEYWORDS = ("delete", "purge", "terminate", "payout/execute", "transfer/confirm", "settlement/commit")


def infer_digipay_module(folder_name: str, api_name: str, path: str) -> tuple[str, str]:
    haystack = f"{folder_name} {api_name} {path}".lower()
    for mod_id, mod_name, keywords in DIGIPAY_MODULES:
        if any(kw in haystack for kw in keywords):
            return mod_id, mod_name
    return "MOD-01", "User Onboarding"


def normalize_path_template(raw_url: str) -> str:
    # Strip leading {{baseUrl}} or scheme+host, then convert remaining {{var}} in path to {var}
    cleaned = re.sub(r"^\{\{[^}]+\}\}", "", (raw_url or "").strip())
    if cleaned.startswith("http://") or cleaned.startswith("https://"):
        parsed = urlparse(cleaned)
        path = parsed.path or "/"
    else:
        path = cleaned.split("?")[0] or "/"
    path = re.sub(r"\{\{([A-Za-z_][A-Za-z0-9_]*)\}\}", r"{\1}", path)
    if not path.startswith("/"):
        path = f"/{path}"
    # Normalize :id and {id} into {id}
    path = re.sub(r":([A-Za-z_][A-Za-z0-9_]*)", r"{\1}", path)
    return re.sub(r"//+", "/", path)


def _extract_postman_url(url_obj: Any, variables: dict[str, str]) -> tuple[str, str, list[dict], list[dict]]:
    structured_path = ""
    if isinstance(url_obj, str):
        raw = url_obj
        query_params = []
        path_params = []
    elif isinstance(url_obj, dict):
        raw = url_obj.get("raw", "")
        if isinstance(url_obj.get("path"), list) and url_obj["path"]:
            structured_path = "/" + "/".join(str(seg) for seg in url_obj["path"])
        if not raw:
            host = ".".join(url_obj.get("host", [])) if isinstance(url_obj.get("host"), list) else str(url_obj.get("host", ""))
            raw = f"{host}{structured_path}".strip("/")
        query_params = [
            {"key": q.get("key", ""), "value": q.get("value", ""), "disabled": q.get("disabled", False)}
            for q in url_obj.get("query", []) if isinstance(q, dict)
        ]
        path_params = [
            {"key": p.get("key", ""), "value": p.get("value", ""), "description": p.get("description", "")}
            for p in url_obj.get("variable", []) if isinstance(p, dict)
        ]
    else:
        raw, query_params, path_params = "", [], []

    if structured_path:
        path_template = normalize_path_template(structured_path)
    else:
        resolved = raw
        for k, v in variables.items():
            if "url" in k.lower() or "host" in k.lower() or str(v).startswith("http"):
                resolved = resolved.replace(f"{{{{{k}}}}}", str(v))
        path_template = normalize_path_template(resolved or raw)
    # Also detect {param} or :param inside path_template
    found_vars = re.findall(r"\{([A-Za-z0-9_]+)\}", path_template)
    existing_keys = {p["key"] for p in path_params}
    for var in found_vars:
        if var not in existing_keys:
            path_params.append({"key": var, "value": "", "description": "Path parameter"})
    return raw, path_template, query_params, path_params


def _extract_postman_auth(auth_obj: Any, inherited_auth: str) -> str:
    if not isinstance(auth_obj, dict):
        return inherited_auth
    auth_type = auth_obj.get("type")
    if not auth_type or auth_type == "inherit":
        return inherited_auth
    mapping = {
        "bearer": "Bearer",
        "oauth2": "OAuth 2.0",
        "apikey": "API Key",
        "basic": "Basic",
        "noauth": "None",
    }
    return mapping.get(auth_type.lower(), auth_type)


def _extract_postman_body(body_obj: Any) -> tuple[str, dict[str, Any]]:
    if not isinstance(body_obj, dict):
        return "None", {}
    mode = body_obj.get("mode", "")
    if mode == "raw":
        raw_text = body_obj.get("raw", "")
        lang = body_obj.get("options", {}).get("raw", {}).get("language", "json")
        parsed_json: Any = raw_text
        if lang == "json" or (isinstance(raw_text, str) and raw_text.strip().startswith(("{", "["))):
            try:
                parsed_json = json.loads(raw_text)
            except Exception:
                parsed_json = raw_text
        return ("JSON" if lang == "json" else "Raw"), {"mode": "raw", "language": lang, "sample": parsed_json}
    if mode == "urlencoded":
        fields = [
            {"key": f.get("key", ""), "value": f.get("value", ""), "type": f.get("type", "text")}
            for f in body_obj.get("urlencoded", []) if isinstance(f, dict)
        ]
        return "Form URL-Encoded", {"mode": "urlencoded", "fields": fields}
    if mode == "formdata":
        fields = [
            {"key": f.get("key", ""), "value": f.get("value", ""), "type": f.get("type", "text")}
            for f in body_obj.get("formdata", []) if isinstance(f, dict)
        ]
        return "Form Data", {"mode": "formdata", "fields": fields}
    return "Other", {"mode": mode}


def parse_postman_collection(raw_bytes: bytes) -> dict[str, Any]:
    try:
        data = json.loads(raw_bytes.decode("utf-8"))
    except Exception as exc:
        raise ValueError(f"Invalid JSON in Postman collection: {exc}") from exc

    info = data.get("info")
    if not isinstance(info, dict) or "item" not in data:
        raise ValueError("Invalid Postman collection structure: missing 'info' or 'item'.")

    schema_url = str(info.get("schema", ""))
    format_version = "v2.1.0" if "v2.1.0" in schema_url else (schema_url or "v2.x")
    collection_name = info.get("name", "Postman Collection")

    variables: dict[str, str] = {}
    for var in data.get("variable", []):
        if isinstance(var, dict) and var.get("key"):
            variables[str(var["key"])] = str(var.get("value", ""))

    collection_auth = _extract_postman_auth(data.get("auth"), "None")
    warnings: list[str] = []

    if "v2.1.0" not in schema_url:
        warnings.append(f"Collection schema '{schema_url or 'unknown'}' detected; recommended format is Postman Collection v2.1.0.")

    # Check top-level events
    for ev in data.get("event", []):
        if isinstance(ev, dict) and ev.get("listen") in ("prerequest", "test"):
            exec_lines = ev.get("script", {}).get("exec", [])
            if exec_lines:
                warnings.append(f"Collection-level '{ev['listen']}' script detected ({len(exec_lines)} lines). Scripts are flagged for QA review rather than auto-executed.")

    endpoints: list[dict[str, Any]] = []

    def walk_items(items: list[Any], folder_path: str, parent_auth: str):
        for item in items:
            if not isinstance(item, dict):
                continue
            item_auth = _extract_postman_auth(item.get("auth"), parent_auth)
            if "item" in item and isinstance(item["item"], list):
                next_folder = f"{folder_path}/{item.get('name', 'Folder')}".strip("/")
                walk_items(item["item"], next_folder, item_auth)
                continue

            req = item.get("request")
            if not isinstance(req, dict):
                continue

            api_name = item.get("name", "Unnamed Request")
            method = str(req.get("method", "GET")).upper()
            req_auth = _extract_postman_auth(req.get("auth"), item_auth)
            raw_url, path_template, query_params, path_params = _extract_postman_url(req.get("url"), variables)
            headers = {
                h.get("key", ""): h.get("value", "")
                for h in req.get("header", [])
                if isinstance(h, dict) and h.get("key") and not h.get("disabled")
            }
            request_type, request_body = _extract_postman_body(req.get("body"))

            # Inspect request-level scripts & dynamic variables (Section 11.4)
            script_warnings: list[str] = []
            for ev in item.get("event", []):
                if isinstance(ev, dict) and ev.get("listen") in ("prerequest", "test"):
                    lines = [ln for ln in ev.get("script", {}).get("exec", []) if str(ln).strip()]
                    if lines:
                        script_warnings.append(f"Postman '{ev['listen']}' script present ({len(lines)} lines); dynamic tokens/signatures may require manual auth profile setup.")
            unresolved_vars = re.findall(r"\{\{([^}]+)\}\}", json.dumps({"url": raw_url, "headers": headers, "body": request_body}))
            unresolved_vars = sorted({v for v in unresolved_vars if v not in variables})
            if unresolved_vars:
                script_warnings.append(f"Unresolved environment/dynamic variables: {', '.join(unresolved_vars)}")

            examples = []
            for ex in item.get("response", []):
                if isinstance(ex, dict):
                    examples.append({
                        "name": ex.get("name", "Example"),
                        "status": ex.get("status", ""),
                        "code": ex.get("code", 200),
                        "body_preview": str(ex.get("body", ""))[:400],
                    })

            mod_id, mod_name = infer_digipay_module(folder_path, api_name, path_template)
            is_destructive = method == "DELETE" or any(kw in path_template.lower() for kw in DESTRUCTIVE_KEYWORDS)

            endpoints.append({
                "folder_name": folder_path or mod_name,
                "module_id": mod_id,
                "module_name": mod_name,
                "api_name": api_name,
                "method": method,
                "url": raw_url or path_template,
                "path_template": path_template,
                "auth_type": req_auth,
                "request_type": request_type,
                "headers": headers,
                "query_params": query_params,
                "path_params": path_params,
                "request_body": request_body,
                "response_schemas": {},
                "examples": examples,
                "has_scripts": bool(script_warnings),
                "script_warnings": script_warnings,
                "is_destructive": is_destructive,
            })

    walk_items(data.get("item", []), "", collection_auth)
    return {
        "source_name": collection_name,
        "format_version": format_version,
        "collection_variables": variables,
        "warnings": warnings,
        "endpoints": endpoints,
    }


def _resolve_schema_ref(schema: Any, components: dict[str, Any], depth: int = 0) -> Any:
    if depth > 4 or not isinstance(schema, dict):
        return schema
    if "$ref" in schema:
        ref_path = str(schema["$ref"]).split("/")
        ref_name = ref_path[-1]
        target = components.get("schemas", {}).get(ref_name) or components.get("definitions", {}).get(ref_name)
        if isinstance(target, dict):
            return _resolve_schema_ref(target, components, depth + 1)
    resolved = dict(schema)
    if "properties" in resolved and isinstance(resolved["properties"], dict):
        resolved["properties"] = {
            k: _resolve_schema_ref(v, components, depth + 1)
            for k, v in resolved["properties"].items()
        }
    if "items" in resolved:
        resolved["items"] = _resolve_schema_ref(resolved["items"], components, depth + 1)
    return resolved


def parse_openapi_spec(raw_bytes: bytes, filename: str = "openapi.yaml") -> dict[str, Any]:
    text = raw_bytes.decode("utf-8")
    try:
        if filename.lower().endswith(".json") or text.lstrip().startswith("{"):
            data = json.loads(text)
        else:
            data = yaml.safe_load(text)
    except Exception as exc:
        raise ValueError(f"Invalid OpenAPI JSON/YAML: {exc}") from exc

    if not isinstance(data, dict) or "paths" not in data:
        raise ValueError("Invalid OpenAPI/Swagger specification: missing 'paths'.")

    spec_version = str(data.get("openapi") or data.get("swagger") or "3.0.x")
    info = data.get("info", {})
    title = info.get("title", filename)
    components = data.get("components", {})
    if "definitions" in data and "definitions" not in components:
        components["definitions"] = data["definitions"]

    security_schemes = components.get("securitySchemes") or data.get("securityDefinitions") or {}
    global_security = data.get("security", [])

    servers = data.get("servers", [])
    base_url = servers[0].get("url", "") if servers and isinstance(servers[0], dict) else ""

    endpoints: list[dict[str, Any]] = []
    http_methods = {"get", "post", "put", "patch", "delete", "head", "options"}

    for path, path_item in (data.get("paths") or {}).items():
        if not isinstance(path_item, dict):
            continue
        shared_params = path_item.get("parameters", [])
        for method_key, operation in path_item.items():
            if method_key.lower() not in http_methods or not isinstance(operation, dict):
                continue
            method = method_key.upper()
            tags = operation.get("tags", [])
            folder_name = tags[0] if tags else "API Spec"
            api_name = operation.get("summary") or operation.get("operationId") or f"{method} {path}"

            params = list(shared_params) + list(operation.get("parameters", []))
            query_params, path_params, headers = [], [], {}
            for p in params:
                if not isinstance(p, dict):
                    continue
                loc = p.get("in", "query")
                entry = {
                    "key": p.get("name", ""),
                    "required": bool(p.get("required", False)),
                    "type": p.get("schema", {}).get("type", p.get("type", "string")),
                    "description": p.get("description", ""),
                }
                if loc == "query":
                    query_params.append(entry)
                elif loc == "path":
                    path_params.append(entry)
                elif loc == "header":
                    headers[entry["key"]] = f"<{entry['type']}>"

            request_body: dict[str, Any] = {}
            request_type = "None"
            rb = operation.get("requestBody", {})
            if isinstance(rb, dict) and isinstance(rb.get("content"), dict):
                content = rb["content"]
                if "application/json" in content:
                    request_type = "JSON"
                    raw_schema = content["application/json"].get("schema", {})
                    request_body = {"mode": "schema", "schema": _resolve_schema_ref(raw_schema, components)}
                elif "multipart/form-data" in content:
                    request_type = "Form Data"
                    raw_schema = content["multipart/form-data"].get("schema", {})
                    request_body = {"mode": "formdata", "schema": _resolve_schema_ref(raw_schema, components)}
                elif content:
                    ct = next(iter(content))
                    request_type = ct
                    request_body = {"mode": ct, "schema": _resolve_schema_ref(content[ct].get("schema", {}), components)}

            responses: dict[str, Any] = {}
            for status_code, resp_obj in (operation.get("responses") or {}).items():
                if not isinstance(resp_obj, dict):
                    continue
                resp_content = resp_obj.get("content", {})
                json_schema = resp_content.get("application/json", {}).get("schema", {}) if isinstance(resp_content, dict) else {}
                responses[str(status_code)] = {
                    "description": resp_obj.get("description", ""),
                    "schema": _resolve_schema_ref(json_schema, components) if json_schema else {},
                }

            op_security = operation.get("security", global_security)
            auth_type = "None"
            if op_security:
                scheme_names = []
                for sec_req in op_security:
                    if isinstance(sec_req, dict):
                        scheme_names.extend(sec_req.keys())
                if scheme_names:
                    first_scheme = security_schemes.get(scheme_names[0], {})
                    s_type = str(first_scheme.get("type", "")).lower()
                    if s_type == "http" and str(first_scheme.get("scheme", "")).lower() == "bearer":
                        auth_type = "Bearer"
                    elif s_type == "oauth2":
                        auth_type = "OAuth 2.0"
                    elif s_type == "apikey":
                        auth_type = "API Key"
                    else:
                        auth_type = scheme_names[0]

            path_template = normalize_path_template(path)
            mod_id, mod_name = infer_digipay_module(folder_name, api_name, path_template)
            is_destructive = method == "DELETE" or any(kw in path_template.lower() for kw in DESTRUCTIVE_KEYWORDS)

            endpoints.append({
                "folder_name": folder_name,
                "module_id": mod_id,
                "module_name": mod_name,
                "api_name": api_name,
                "method": method,
                "url": f"{base_url.rstrip('/')}{path}" if base_url else path,
                "path_template": path_template,
                "auth_type": auth_type,
                "request_type": request_type,
                "headers": headers,
                "query_params": query_params,
                "path_params": path_params,
                "request_body": request_body,
                "response_schemas": responses,
                "examples": [],
                "has_scripts": False,
                "script_warnings": [],
                "is_destructive": is_destructive,
            })

    return {
        "source_name": title,
        "format_version": spec_version,
        "collection_variables": {"base_url": base_url} if base_url else {},
        "warnings": [] if endpoints else ["No operations found in OpenAPI spec."],
        "endpoints": endpoints,
    }


def compare_postman_and_openapi(postman_endpoints: list[dict[str, Any]], openapi_endpoints: list[dict[str, Any]]) -> dict[str, Any]:
    pm_map = {(e["method"], e["path_template"]): e for e in postman_endpoints}
    oa_map = {(e["method"], e["path_template"]): e for e in openapi_endpoints}

    matched = []
    missing_in_openapi = []
    missing_in_postman = []
    inconsistencies = []

    for key, pm in pm_map.items():
        if key not in oa_map:
            missing_in_openapi.append({"method": key[0], "path": key[1], "api_name": pm["api_name"]})
        else:
            oa = oa_map[key]
            matched.append({"method": key[0], "path": key[1], "api_name": pm["api_name"]})
            pm_auth = (pm.get("auth_type") or "None").lower()
            oa_auth = (oa.get("auth_type") or "None").lower()
            if pm_auth != oa_auth:
                inconsistencies.append({
                    "method": key[0],
                    "path": key[1],
                    "issue": f"Auth mismatch: Postman='{pm.get('auth_type')}' vs OpenAPI='{oa.get('auth_type')}'",
                })
            pm_q = {q.get("key") for q in pm.get("query_params", []) if q.get("key")}
            oa_q = {q.get("key") for q in oa.get("query_params", []) if q.get("key")}
            if oa_q - pm_q:
                inconsistencies.append({
                    "method": key[0],
                    "path": key[1],
                    "issue": f"Query params documented in OpenAPI missing from Postman: {sorted(oa_q - pm_q)}",
                })

    for key, oa in oa_map.items():
        if key not in pm_map:
            missing_in_postman.append({"method": key[0], "path": key[1], "api_name": oa["api_name"]})

    return {
        "matched_count": len(matched),
        "missing_in_openapi_count": len(missing_in_openapi),
        "missing_in_postman_count": len(missing_in_postman),
        "inconsistency_count": len(inconsistencies),
        "matched": matched,
        "missing_in_openapi": missing_in_openapi,
        "missing_in_postman": missing_in_postman,
        "inconsistencies": inconsistencies,
    }
