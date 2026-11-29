import os
import secrets
from collections.abc import Iterator
from contextlib import asynccontextmanager
from datetime import timedelta
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy import create_engine, delete, event, select
from sqlalchemy.engine import URL
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .models import Base, User, UserSession, utc_now
from .schemas import AuthResponse, Credentials, PublicUser, Registration
from .security import bearer_token_hash, digest_token, hash_password, unauthorized, verify_password


DEFAULT_DATABASE = URL.create(
    "sqlite", database=str(Path(__file__).resolve().parents[1] / "fhserver.sqlite3")
)
SESSION_LIFETIME = timedelta(days=30)

router = APIRouter(prefix="/auth", tags=["auth"])


def get_db(request: Request) -> Iterator[Session]:
    with Session(request.app.state.engine, expire_on_commit=False) as session:
        yield session


Database = Annotated[Session, Depends(get_db)]
TokenHash = Annotated[str, Depends(bearer_token_hash)]


def issue_session(db: Session, user: User, response: Response) -> AuthResponse:
    now = utc_now()
    token = secrets.token_urlsafe(32)
    expires_at = now + SESSION_LIFETIME
    db.execute(
        delete(UserSession).where(UserSession.user_id == user.id, UserSession.expires_at <= now)
    )
    db.add(UserSession(token_hash=digest_token(token), user_id=user.id, expires_at=expires_at))
    db.commit()
    response.headers["Cache-Control"] = "no-store"
    return AuthResponse(token=token, expires_at=expires_at, user=PublicUser.model_validate(user))


@router.post("/register", status_code=status.HTTP_201_CREATED)
def register(data: Registration, db: Database, response: Response) -> AuthResponse:
    user = User(
        email=data.email,
        password_hash=hash_password(data.password.get_secret_value()),
        first_name=data.first_name,
        last_name=data.last_name,
    )
    db.add(user)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        existing_id = db.scalar(select(User.id).where(User.email == data.email))
        if existing_id is None:
            raise
        raise HTTPException(status_code=409, detail="Этот email уже зарегистрирован") from None
    return issue_session(db, user, response)


@router.post("/login")
def login(data: Credentials, db: Database, response: Response) -> AuthResponse:
    user = db.scalar(select(User).where(User.email == data.email))
    stored_hash = user.password_hash if user is not None else None
    password_matches = verify_password(data.password.get_secret_value(), stored_hash)
    if user is None or not password_matches:
        raise unauthorized("Неверный email или пароль")
    return issue_session(db, user, response)


@router.get("/me")
def me(db: Database, token_hash: TokenHash, response: Response) -> PublicUser:
    user = db.scalar(
        select(User)
        .join(UserSession, UserSession.user_id == User.id)
        .where(UserSession.token_hash == token_hash, UserSession.expires_at > utc_now())
    )
    if user is None:
        raise unauthorized()
    response.headers["Cache-Control"] = "no-store"
    return PublicUser.model_validate(user)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(db: Database, token_hash: TokenHash) -> Response:
    db.execute(delete(UserSession).where(UserSession.token_hash == token_hash))
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


def create_app(database_url: str | URL | None = None) -> FastAPI:
    engine = create_engine(database_url or os.getenv("DATABASE_URL") or DEFAULT_DATABASE)
    if engine.dialect.name == "sqlite":
        @event.listens_for(engine, "connect")
        def enable_foreign_keys(connection, _record) -> None:
            connection.execute("PRAGMA foreign_keys=ON")

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        application.state.engine = engine
        try:
            Base.metadata.create_all(engine)
            yield
        finally:
            engine.dispose()

    application = FastAPI(title="FHserver", lifespan=lifespan)

    @application.exception_handler(RequestValidationError)
    async def invalid_request(_request: Request, error: RequestValidationError) -> JSONResponse:
        errors = [
            {
                "loc": item["loc"][:-1] if item["type"] == "extra_forbidden" else item["loc"],
                "msg": item["msg"],
                "type": item["type"],
            }
            for item in error.errors()
        ]
        return JSONResponse(status_code=422, content={"detail": errors})

    application.include_router(router)
    return application


app = create_app()
