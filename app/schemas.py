import re
from datetime import UTC, datetime
from typing import Annotated
from uuid import UUID

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    StringConstraints,
    field_validator,
)


EMAIL_PATTERN = re.compile(
    r"[a-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[a-z0-9!#$%&'*+/=?^_`{|}~-]+)*"
    r"@(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",
    re.ASCII,
)


def normalize_email(value: str) -> str:
    value = value.lower()
    if not EMAIL_PATTERN.fullmatch(value) or len(value.split("@", 1)[0]) > 64:
        raise ValueError("Проверьте адрес электронной почты")
    return value


def as_utc(value: datetime) -> datetime:
    # SQLite returns stored UTC timestamps without a timezone.
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


Email = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=3, max_length=255),
    AfterValidator(normalize_email),
]
Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]
UTCTimestamp = Annotated[datetime, AfterValidator(as_utc)]


class Credentials(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: Email
    password: SecretStr = Field(min_length=1, max_length=128)

    @field_validator("password")
    @classmethod
    def validate_password_encoding(cls, value: SecretStr) -> SecretStr:
        try:
            value.get_secret_value().encode("utf-8")
        except UnicodeEncodeError:
            raise ValueError("Пароль содержит недопустимый символ") from None
        return value


class Registration(Credentials):
    password: SecretStr = Field(min_length=12, max_length=128)
    first_name: Name | None = None
    last_name: Name | None = None

    @field_validator("first_name", "last_name", mode="before")
    @classmethod
    def blank_name_as_none(cls, value: object) -> object:
        if isinstance(value, str) and not value.strip():
            return None
        return value


class PublicUser(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    first_name: str | None
    last_name: str | None
    email: str | None
    email_verified: bool
    avatar_url: str | None
    created_at: UTCTimestamp
    updated_at: UTCTimestamp


class AuthResponse(BaseModel):
    token: str
    expires_at: UTCTimestamp
    user: PublicUser
