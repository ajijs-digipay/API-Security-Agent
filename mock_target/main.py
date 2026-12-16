"""Controlled QA/UAT Mock DigiPay API Target for acceptance & retest verification."""
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse


app = FastAPI(title="DigiPay Mock QA Target", version="1.0.0")

# Toggleable state so QA can simulate developer fixes and verify Retest Passed vs Retest Failed
SECURITY_FLAGS = {
    "bola_fixed": False,
    "kyc_auth_fixed": False,
}

USERS = {
    "usr_1001": {"user_id": "usr_1001", "name": "Aarav Sharma", "role": "customer", "balance": 1500.0, "kyc_status": "PENDING"},
    "usr_1002": {"user_id": "usr_1002", "name": "Priya Nair", "role": "customer", "balance": 8400.0, "kyc_status": "VERIFIED"},
}

TOKENS = {
    "digipay-qa-token-user-1001": "usr_1001",
    "digipay-qa-token-user-1002": "usr_1002",
}


def _authenticate(authorization: str | None) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing or invalid Bearer token")
    token = authorization.removeprefix("Bearer ").strip()
    user_id = TOKENS.get(token)
    if not user_id:
        raise HTTPException(status_code=401, detail="Expired or unknown token")
    return user_id


@app.post("/qa-admin/toggle-fix")
def toggle_fix(bola_fixed: bool = True, kyc_auth_fixed: bool = True):
    SECURITY_FLAGS["bola_fixed"] = bola_fixed
    SECURITY_FLAGS["kyc_auth_fixed"] = kyc_auth_fixed
    return SECURITY_FLAGS


@app.post("/api/v1/onboarding/register", status_code=201)
async def register_user(request: Request):
    try:
        payload = await request.json()
    except Exception:
        # Intentional error disclosure for QA scanner detection
        return JSONResponse(status_code=500, content={"error": "Traceback (most recent call last): json.decoder.JSONDecodeError"})
    # Intentional mass assignment reflection vulnerability
    return {
        "status": "registered",
        "user": payload,
        "role": payload.get("role", "customer"),
        "kyc_status": payload.get("kyc_status", "PENDING"),
    }


@app.get("/api/v1/onboarding/users/{user_id}/profile")
def get_profile(user_id: str, authorization: str | None = Header(default=None)):
    caller = _authenticate(authorization)
    if SECURITY_FLAGS["bola_fixed"] and caller != user_id:
        raise HTTPException(status_code=403, detail="Access denied to another user's profile")
    user = USERS.get(user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    resp = JSONResponse(content=user)
    if SECURITY_FLAGS["bola_fixed"]:
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Cache-Control"] = "no-store"
    return resp


@app.post("/api/v1/onboarding/verify-otp")
async def verify_otp(payload: dict):
    # Securely rejects malformed OTP without rate-limit header (medium finding)
    if not payload.get("otp") or str(payload.get("otp")) != "123456":
        raise HTTPException(status_code=400, detail="Invalid OTP")
    return {"verified": True}


@app.post("/api/v1/wallet/topup")
async def topup_wallet(payload: dict, authorization: str | None = Header(default=None)):
    _authenticate(authorization)
    amount = float(payload.get("amount", 0))
    if amount <= 0:
        raise HTTPException(status_code=422, detail="Amount must be positive")
    return {"status": "credited", "amount": amount}


@app.get("/api/v1/kyc/{user_id}/status")
def kyc_status(user_id: str, authorization: str | None = Header(default=None)):
    if SECURITY_FLAGS["kyc_auth_fixed"]:
        caller = _authenticate(authorization)
        if SECURITY_FLAGS["bola_fixed"] and caller != user_id:
            raise HTTPException(status_code=403, detail="Access denied to another user's KYC record")
    user = USERS.get(user_id, {"user_id": user_id, "kyc_status": "PENDING"})
    return {"user_id": user_id, "kyc_status": user["kyc_status"]}


@app.get("/api/v1/kyc/debug/export")
def kyc_debug_export():
    # Intentional unauthenticated shadow debug route
    return {"records": list(USERS.values())}
