import hashlib
import re
import secrets
from threading import BoundedSemaphore
from typing import Annotated

from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer


bearer = HTTPBearer(auto_error=False)
TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_-]{43}")
DUMMY_HASH = "scrypt$" + "00" * 16 + "$" + "00" * 32
password_workers = BoundedSemaphore(2)


def derive_password_key(password: str, salt: bytes) -> bytes:
    if not password_workers.acquire(blocking=False):
        raise HTTPException(
            status_code=503,
            detail="Сервер занят. Попробуйте ещё раз.",
            headers={"Retry-After": "1"},
        )
    try:
        return hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=2**17,
            r=8,
            p=1,
            maxmem=160 * 1024**2,
            dklen=32,
        )
    finally:
        password_workers.release()


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    key = derive_password_key(password, salt)
    return f"scrypt${salt.hex()}${key.hex()}"


def verify_password(password: str, stored_hash: str | None) -> bool:
    _, salt, expected = (stored_hash or DUMMY_HASH).split("$")
    actual = derive_password_key(password, bytes.fromhex(salt))
    return secrets.compare_digest(actual, bytes.fromhex(expected)) and stored_hash is not None


def unauthorized(detail: str = "Сессия недействительна или истекла") -> HTTPException:
    return HTTPException(status_code=401, detail=detail, headers={"WWW-Authenticate": "Bearer"})


def digest_token(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def bearer_token_hash(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
) -> str:
    if credentials is None or not TOKEN_PATTERN.fullmatch(credentials.credentials):
        raise unauthorized()
    return digest_token(credentials.credentials)
