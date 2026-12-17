import base64
import hashlib
import re
from typing import Any
from cryptography.fernet import Fernet
from fastapi import Header, HTTPException, status

from .config import settings


USER_ROLES = {
    "QA Lead",
    "QA Engineer",
    "Developer",
    "Technical Lead",
    "Administrator",
}

ROLE_PERMISSIONS: dict[str, set[str]] = {
    "Administrator": {
        "env:write", "auth:write", "import:write", "record:write", "testcase:generate",
        "scan:approve", "scan:run", "scan:cancel", "finding:validate",
        "finding:lifecycle", "retest:run", "report:export", "audit:read",
    },
    "QA Lead": {
        "env:write", "auth:write", "import:write", "record:write", "testcase:generate",
        "scan:approve", "scan:run", "scan:cancel", "finding:validate",
        "finding:lifecycle", "retest:run", "report:export", "audit:read",
    },
    "QA Engineer": {
        "import:write", "record:write", "testcase:generate", "scan:run", "scan:cancel",
        "finding:validate", "finding:lifecycle", "retest:run", "report:export",
    },
    "Technical Lead": {
        "finding:validate", "finding:lifecycle", "report:export", "audit:read",
    },
    "Developer": {
        "finding:lifecycle", "report:export",
    },
}


def _get_fernet() -> Fernet:
    digest = hashlib.sha256(settings.secret_key.encode("utf-8")).digest()
    key = base64.urlsafe_b64encode(digest)
    return Fernet(key)


def encrypt_secret(plaintext: str) -> str:
    if not plaintext:
        return ""
    return _get_fernet().encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_secret(ciphertext: str) -> str:
    if not ciphertext:
        return ""
    return _get_fernet().decrypt(ciphertext.encode("utf-8")).decode("utf-8")


def mask_secret(value: str, visible_tail: int = 4) -> str:
    if not value:
        return ""
    if len(value) <= visible_tail + 2:
        return "*" * len(value)
    return f"{'*' * 8}{value[-visible_tail:]}"


_SENSITIVE_KEY_PATTERN = re.compile(
    r"(authorization|x-api-key|api[_-]?key|token|secret|password|passcode|pin|cvv|card|ssn|pan|aadhaar|bank[_-]?account|iban|refresh[_-]?token)",
    re.IGNORECASE,
)
_BEARER_PATTERN = re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)
_JWT_PATTERN = re.compile(r"\beyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\b")
_CARD_PATTERN = re.compile(r"\b(?:\d[ -]*?){13,19}\b")


def mask_text(text: str) -> str:
    if not text:
        return text
    masked = _BEARER_PATTERN.sub(r"\1****REDACTED****", text)
    masked = _JWT_PATTERN.sub("eyJ****.****.****", masked)
    masked = _CARD_PATTERN.sub("****MASKED_NUMBER****", masked)
    return masked


def mask_dict(data: Any) -> Any:
    if isinstance(data, dict):
        result: dict[str, Any] = {}
        for k, v in data.items():
            if _SENSITIVE_KEY_PATTERN.search(str(k)):
                result[k] = mask_secret(str(v)) if v else ""
            else:
                result[k] = mask_dict(v)
        return result
    if isinstance(data, list):
        return [mask_dict(item) for item in data]
    if isinstance(data, str):
        return mask_text(data)
    return data


class ActorContext:
    def __init__(self, username: str, role: str):
        self.username = username
        self.role = role


def get_actor(
    x_digipay_user: str = Header(default="qa-lead"),
    x_digipay_role: str = Header(default="QA Lead"),
) -> ActorContext:
    if x_digipay_role not in USER_ROLES:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Unsupported role '{x_digipay_role}'. Allowed roles: {sorted(USER_ROLES)}",
        )
    return ActorContext(username=x_digipay_user or "qa-user", role=x_digipay_role)


def require_permission(permission: str):
    def _checker(
        x_digipay_user: str = Header(default="qa-lead"),
        x_digipay_role: str = Header(default="QA Lead"),
    ) -> ActorContext:
        actor = get_actor(x_digipay_user=x_digipay_user, x_digipay_role=x_digipay_role)
        perms = ROLE_PERMISSIONS.get(actor.role, set())
        if permission not in perms:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{actor.role}' lacks required permission '{permission}'.",
            )
        return actor
    return _checker
