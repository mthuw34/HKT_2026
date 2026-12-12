import logging
import secrets
import threading
import time
from datetime import datetime, timezone, timedelta
from uuid import uuid4
import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, Field
from app.config import settings
from app.security.crypto import indicator_hash
from app.security.ratelimit import limiter

router = APIRouter(prefix="/v1/auth")
ph = PasswordHasher()
bearer = HTTPBearer(auto_error=False)

class PhoneRequest(BaseModel):
    phone: str = Field(pattern=r"^\+?\d{9,15}$")
class VerifyRequest(BaseModel):
    request_id: str
    otp: str = Field(min_length=1, max_length=64)
    device_id: str = Field(min_length=1, max_length=256)
class RefreshRequest(BaseModel):
    refresh_token: str = Field(max_length=512)

class AuthStore:
    def __init__(self):
        self.otps = {}
        self.refresh = {}
        self.lock = threading.Lock()
        self.otp_test_hook = None  # Tests may inject a callback; plaintext is never retained.

    def cleanup(self):
        now = time.time()
        for mapping in (self.otps, self.refresh):
            for key in [k for k, v in mapping.items() if v["expires"] <= now]:
                del mapping[key]

store = AuthStore()

def tokens(user, device):
    now = datetime.now(timezone.utc)
    access = jwt.encode({"sub": user, "device": device, "iat": now, "exp": now + timedelta(minutes=15), "iss": "familyshield", "aud": "familyshield-api"}, settings.jwt_secret, algorithm="HS256")
    selector = uuid4().hex
    raw = selector + "." + secrets.token_urlsafe(32)
    store.refresh[selector] = {"hash": ph.hash(raw), "user": user, "device": device, "expires": time.time() + 30*86400}
    return {"access_token": access, "refresh_token": raw, "expires_in": 900}

@router.post("/request-otp")
def request_otp(body: PhoneRequest, request: Request):
    limiter.check("otp-ip:" + request.client.host, 5)
    limiter.check("otp-phone:" + indicator_hash(body.phone, "phone"), 5)
    otp = f"{secrets.randbelow(1000000):06d}"
    request_id = uuid4().hex
    with store.lock:
        store.cleanup()
        store.otps[request_id] = {"hash": ph.hash(otp), "user": indicator_hash(body.phone, "phone"), "attempts": 0, "expires": time.time() + 300}
    logging.getLogger(__name__).warning("DEMO OTP: %s", otp)
    if store.otp_test_hook:
        store.otp_test_hook(request_id, otp)
    return {"request_id": request_id}

@router.post("/verify-otp")
def verify_otp(body: VerifyRequest, request: Request):
    limiter.check("verify:" + request.client.host, 30)
    with store.lock:
        store.cleanup()
        record = store.otps.get(body.request_id)
        if not record or record["attempts"] >= 5:
            raise HTTPException(401, "OTP không hợp lệ hoặc đã khóa")
        try:
            ph.verify(record["hash"], body.otp)
        except VerificationError:
            record["attempts"] += 1
            raise HTTPException(401, "OTP không hợp lệ") from None
        del store.otps[body.request_id]
        return tokens(record["user"], body.device_id)

@router.post("/refresh")
def refresh(body: RefreshRequest, request: Request):
    limiter.check("refresh:" + request.client.host, 30)
    with store.lock:
        store.cleanup()
        key = body.refresh_token.split(".", 1)[0]
        record = store.refresh.get(key)
        if not record:
            raise HTTPException(401, "Refresh token không hợp lệ")
        try:
            ph.verify(record["hash"], body.refresh_token)
        except VerificationError:
            raise HTTPException(401, "Refresh token không hợp lệ") from None
        del store.refresh[key]
        return tokens(record["user"], record["device"])

def require_user(credentials: HTTPAuthorizationCredentials | None = Depends(bearer)) -> str:
    if credentials is None:
        raise HTTPException(401, "Cần đăng nhập", headers={"WWW-Authenticate": "Bearer"})
    try:
        payload = jwt.decode(credentials.credentials, settings.jwt_secret, algorithms=["HS256"], issuer="familyshield", audience="familyshield-api", options={"require": ["sub", "iat", "exp"]})
        if not isinstance(payload["sub"], str) or not payload["sub"]:
            raise ValueError()
        return payload["sub"]
    except (jwt.PyJWTError, ValueError):
        raise HTTPException(401, "Token không hợp lệ", headers={"WWW-Authenticate": "Bearer"}) from None
