from datetime import datetime
from typing import Optional

from pydantic import BaseModel, EmailStr, Field, field_validator
import re


def _validate_password_strength(v: str) -> str:
    if not re.search(r"[A-Z]", v):
        raise ValueError("Password must contain at least one uppercase letter")
    if not re.search(r"[a-z]", v):
        raise ValueError("Password must contain at least one lowercase letter")
    if not re.search(r"\d", v):
        raise ValueError("Password must contain at least one digit")
    if not re.search(r"[!@#$%^&*(),.?\":{}|<>]", v):
        raise ValueError("Password must contain at least one special character")
    return v


class UserCreate(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=8, max_length=100)

    @field_validator("password")
    @classmethod
    def validate_password(cls, v: str) -> str:
        return _validate_password_strength(v)


class UserResponse(BaseModel):
    id: str
    email: str
    role: str
    is_active: bool
    is_verified: bool
    is_2fa_enabled: bool = False
    created_at: datetime

    class Config:
        from_attributes = True


class LoginRequest(BaseModel):
    email: EmailStr
    password: str
    totp_code: Optional[str] = None


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    requires_2fa: bool = False


class RefreshRequest(BaseModel):
    refresh_token: str


class PasswordResetRequest(BaseModel):
    email: EmailStr


class PasswordResetConfirm(BaseModel):
    token: str
    new_password: str = Field(..., min_length=8, max_length=100)

    @field_validator("new_password")
    @classmethod
    def validate_password(cls, v: str) -> str:
        return _validate_password_strength(v)


class EmailVerifyRequest(BaseModel):
    token: str


class MessageResponse(BaseModel):
    message: str


class RoleUpdateRequest(BaseModel):
    role: str = Field(..., description="One of: user, moderator, admin, super_admin")


class UserListResponse(BaseModel):
    users: list[UserResponse]
    total: int


# 2FA schemas
class TotpSetupResponse(BaseModel):
    secret: str
    provisioning_uri: str


class TotpVerifyRequest(BaseModel):
    code: str = Field(..., min_length=6, max_length=6)


# Change password
class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str = Field(..., min_length=8, max_length=100)

    @field_validator("new_password")
    @classmethod
    def validate_password(cls, v: str) -> str:
        return _validate_password_strength(v)


# Session management
class SessionResponse(BaseModel):
    id: str
    created_at: datetime
    expires_at: datetime
    is_current: bool = False

    class Config:
        from_attributes = True


class SessionListResponse(BaseModel):
    sessions: list[SessionResponse]


# Account deletion
class DeleteAccountRequest(BaseModel):
    password: str
    confirmation: str = Field(..., pattern="^DELETE$")


# API key schemas
class ApiKeyCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    expires_in_days: Optional[int] = Field(None, ge=1, le=365)


class ApiKeyCreateResponse(BaseModel):
    id: str
    name: str
    prefix: str
    key: str  # only returned on creation
    expires_at: Optional[datetime] = None
    created_at: datetime


class ApiKeyResponse(BaseModel):
    id: str
    name: str
    prefix: str
    is_active: bool
    last_used_at: Optional[datetime] = None
    expires_at: Optional[datetime] = None
    created_at: datetime

    class Config:
        from_attributes = True


class ApiKeyListResponse(BaseModel):
    keys: list[ApiKeyResponse]


# OAuth schemas
class OAuthLoginRequest(BaseModel):
    provider: str = Field(..., pattern="^(google|github)$")
    code: str


class OAuthAccountResponse(BaseModel):
    id: str
    provider: str
    provider_email: Optional[str] = None
    created_at: datetime

    class Config:
        from_attributes = True


# Audit log schemas
class AuditLogResponse(BaseModel):
    id: str
    user_id: Optional[str] = None
    action: str
    ip_address: Optional[str] = None
    details: Optional[str] = None
    created_at: datetime

    class Config:
        from_attributes = True


class AuditLogListResponse(BaseModel):
    logs: list[AuditLogResponse]
    total: int


# Webhook schemas
class WebhookCreateRequest(BaseModel):
    url: str = Field(..., min_length=10, max_length=500)
    events: list[str] = Field(..., min_length=1)


class WebhookResponse(BaseModel):
    id: str
    url: str
    events: str
    is_active: bool
    created_at: datetime

    class Config:
        from_attributes = True


class WebhookListResponse(BaseModel):
    webhooks: list[WebhookResponse]


# Cursor pagination
class CursorParams(BaseModel):
    cursor: Optional[str] = None
    limit: int = Field(50, ge=1, le=100)
