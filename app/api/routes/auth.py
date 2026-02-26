import hashlib

from fastapi import APIRouter, Depends, HTTPException, status, Request
from sqlalchemy.ext.asyncio import AsyncSession
from slowapi import Limiter
from slowapi.util import get_remote_address

from app.database import get_db
from app.schemas.auth import (
    UserCreate, UserResponse, LoginRequest, TokenResponse,
    RefreshRequest, PasswordResetRequest, PasswordResetConfirm,
    EmailVerifyRequest, MessageResponse, TotpSetupResponse, TotpVerifyRequest,
    ChangePasswordRequest, SessionListResponse, SessionResponse,
    DeleteAccountRequest, ApiKeyCreateRequest, ApiKeyCreateResponse,
    ApiKeyListResponse, OAuthLoginRequest, OAuthAccountResponse,
)
from app.services.auth import AuthService
from app.services.audit import AuditService
from app.services.totp import generate_totp_secret, get_totp_provisioning_uri, verify_totp_code
from app.services.email import send_verification_email, send_password_reset_email
from app.api.deps import get_current_user
from app.models.user import User
from app.config import settings

router = APIRouter(prefix="/auth", tags=["Authentication"])
limiter = Limiter(key_func=get_remote_address)


def _get_client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _hash_email_for_log(email: str) -> str:
    """Hash email for audit logs to avoid storing PII on failed logins."""
    return hashlib.sha256(email.lower().encode()).hexdigest()[:16]


@router.post("/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
@limiter.limit("5/minute")
async def register(request: Request, user_data: UserCreate, db: AsyncSession = Depends(get_db)):
    auth_service = AuthService(db)
    audit = AuditService(db)

    existing_user = await auth_service.get_user_by_email(user_data.email)
    if existing_user:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Email already registered")

    user = await auth_service.create_user(user_data.email, user_data.password)
    token = await auth_service.create_verification_token(user.id, "email_verification")
    await send_verification_email(user.email, token)
    await audit.log("user.registered", user_id=user.id, ip_address=_get_client_ip(request))

    return user


@router.post("/login", response_model=TokenResponse)
@limiter.limit("10/minute")
async def login(request: Request, login_data: LoginRequest, db: AsyncSession = Depends(get_db)):
    auth_service = AuthService(db)
    audit = AuditService(db)
    user = await auth_service.authenticate_user(login_data.email, login_data.password)

    if not user:
        await audit.log(
            "user.login_failed",
            ip_address=_get_client_ip(request),
            details=f"email_hash:{_hash_email_for_log(login_data.email)}",
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password")

    if user.is_2fa_enabled:
        if not login_data.totp_code:
            # Return a short-lived interim token instead of empty strings
            interim_token = auth_service._create_2fa_interim_token(user.id)
            return TokenResponse(
                access_token=interim_token, refresh_token="", requires_2fa=True,
            )
        totp_secret = auth_service.get_decrypted_totp_secret(user)
        if not totp_secret or not verify_totp_code(totp_secret, login_data.totp_code):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid 2FA code")

    access_token, refresh_token = await auth_service.create_tokens(user)
    await audit.log("user.login", user_id=user.id, ip_address=_get_client_ip(request))

    return TokenResponse(access_token=access_token, refresh_token=refresh_token)


@router.post("/refresh", response_model=TokenResponse)
@limiter.limit("30/minute")
async def refresh_token(request: Request, refresh_data: RefreshRequest, db: AsyncSession = Depends(get_db)):
    auth_service = AuthService(db)
    tokens = await auth_service.refresh_tokens(refresh_data.refresh_token)
    if not tokens:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired refresh token")
    return TokenResponse(access_token=tokens[0], refresh_token=tokens[1])


@router.post("/logout", response_model=MessageResponse)
async def logout(current_user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    auth_service = AuthService(db)
    audit = AuditService(db)
    await auth_service.revoke_all_tokens(current_user.id)
    await audit.log("user.logout", user_id=current_user.id)
    return MessageResponse(message="Successfully logged out")


@router.post("/verify-email", response_model=MessageResponse)
async def verify_email(verify_data: EmailVerifyRequest, db: AsyncSession = Depends(get_db)):
    auth_service = AuthService(db)
    success = await auth_service.verify_email(verify_data.token)
    if not success:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or expired verification token")
    return MessageResponse(message="Email verified successfully")


@router.post("/resend-verification", response_model=MessageResponse)
@limiter.limit("3/hour")
async def resend_verification(
    request: Request, current_user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db),
):
    if current_user.is_verified:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Email already verified")
    auth_service = AuthService(db)
    token = await auth_service.create_verification_token(current_user.id, "email_verification")
    await send_verification_email(current_user.email, token)
    return MessageResponse(message="Verification email sent")


@router.post("/password-reset/request", response_model=MessageResponse)
@limiter.limit("3/hour")
async def request_password_reset(
    request: Request, reset_data: PasswordResetRequest, db: AsyncSession = Depends(get_db),
):
    auth_service = AuthService(db)
    user = await auth_service.get_user_by_email(reset_data.email)
    if user and user.is_active:
        token = await auth_service.create_verification_token(user.id, "password_reset", hours_valid=1)
        await send_password_reset_email(user.email, token)
    return MessageResponse(message="If the email exists, a reset link has been sent")


@router.post("/password-reset/confirm", response_model=MessageResponse)
async def confirm_password_reset(reset_data: PasswordResetConfirm, db: AsyncSession = Depends(get_db)):
    auth_service = AuthService(db)
    success = await auth_service.reset_password(reset_data.token, reset_data.new_password)
    if not success:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or expired reset token, or password recently used")
    return MessageResponse(message="Password reset successfully")


@router.get("/me", response_model=UserResponse)
async def get_current_user_info(current_user: User = Depends(get_current_user)):
    return current_user


# --- Change Password ---

@router.post("/change-password", response_model=MessageResponse)
async def change_password(
    data: ChangePasswordRequest, current_user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db),
):
    auth_service = AuthService(db)
    audit = AuditService(db)
    success = await auth_service.change_password(current_user, data.current_password, data.new_password)
    if not success:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid current password or new password recently used")
    await audit.log("user.password_changed", user_id=current_user.id)
    return MessageResponse(message="Password changed successfully")


# --- 2FA / TOTP ---

@router.post("/2fa/setup", response_model=TotpSetupResponse)
async def setup_2fa(
    current_user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db),
):
    if current_user.is_2fa_enabled:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="2FA already enabled")
    auth_service = AuthService(db)
    secret = generate_totp_secret()
    uri = get_totp_provisioning_uri(secret, current_user.email, issuer=settings.app_name)
    # Store pending secret server-side (encrypted) instead of sending raw secret back
    await auth_service.store_pending_totp_secret(current_user, secret)
    return TotpSetupResponse(secret=secret, provisioning_uri=uri)


@router.post("/2fa/confirm", response_model=MessageResponse)
@limiter.limit("10/minute")
async def confirm_2fa(
    request: Request, data: TotpVerifyRequest,
    current_user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db),
):
    auth_service = AuthService(db)
    # Retrieve the pending secret stored server-side during setup
    secret = await auth_service.get_pending_totp_secret(current_user)
    if not secret:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="No pending 2FA setup found. Call /2fa/setup first.")
    if not verify_totp_code(secret, data.code):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid TOTP code")
    audit = AuditService(db)
    await auth_service.enable_2fa(current_user, secret)
    await audit.log("user.2fa_enabled", user_id=current_user.id, ip_address=_get_client_ip(request))
    return MessageResponse(message="2FA enabled successfully")


@router.post("/2fa/disable", response_model=MessageResponse)
@limiter.limit("10/minute")
async def disable_2fa(
    request: Request, data: TotpVerifyRequest,
    current_user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db),
):
    if not current_user.is_2fa_enabled or not current_user.totp_secret:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="2FA not enabled")
    auth_service = AuthService(db)
    totp_secret = auth_service.get_decrypted_totp_secret(current_user)
    if not totp_secret or not verify_totp_code(totp_secret, data.code):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid TOTP code")
    audit = AuditService(db)
    await auth_service.disable_2fa(current_user)
    await audit.log("user.2fa_disabled", user_id=current_user.id, ip_address=_get_client_ip(request))
    return MessageResponse(message="2FA disabled successfully")


# --- Sessions ---

@router.get("/sessions", response_model=SessionListResponse)
async def list_sessions(current_user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    auth_service = AuthService(db)
    sessions = await auth_service.get_active_sessions(current_user.id)
    return SessionListResponse(
        sessions=[SessionResponse(id=s.id, created_at=s.created_at, expires_at=s.expires_at) for s in sessions]
    )


@router.delete("/sessions/{session_id}", response_model=MessageResponse)
async def revoke_session(
    session_id: str, current_user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db),
):
    auth_service = AuthService(db)
    success = await auth_service.revoke_single_token(session_id, current_user.id)
    if not success:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session not found")
    return MessageResponse(message="Session revoked")


# --- Account Deletion ---

@router.post("/delete-account", response_model=MessageResponse)
async def delete_account(
    request: Request, data: DeleteAccountRequest,
    current_user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db),
):
    auth_service = AuthService(db)
    audit = AuditService(db)
    # Verify password BEFORE logging the deletion event
    success = await auth_service.delete_account(current_user, data.password)
    if not success:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid password")
    await audit.log("user.account_deleted", user_id=current_user.id, ip_address=_get_client_ip(request))
    return MessageResponse(message="Account deleted successfully")


# --- API Keys ---

@router.post("/api-keys", response_model=ApiKeyCreateResponse, status_code=status.HTTP_201_CREATED)
async def create_api_key(
    data: ApiKeyCreateRequest, current_user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db),
):
    auth_service = AuthService(db)
    api_key, raw_key = await auth_service.create_api_key(current_user.id, data.name, data.expires_in_days)
    return ApiKeyCreateResponse(
        id=api_key.id, name=api_key.name, prefix=api_key.prefix,
        key=raw_key, expires_at=api_key.expires_at, created_at=api_key.created_at,
    )


@router.get("/api-keys", response_model=ApiKeyListResponse)
async def list_api_keys(current_user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    auth_service = AuthService(db)
    keys = await auth_service.list_api_keys(current_user.id)
    return ApiKeyListResponse(keys=keys)


@router.delete("/api-keys/{key_id}", response_model=MessageResponse)
async def revoke_api_key(
    key_id: str, current_user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db),
):
    auth_service = AuthService(db)
    success = await auth_service.revoke_api_key(key_id, current_user.id)
    if not success:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="API key not found")
    return MessageResponse(message="API key revoked")


# --- OAuth ---

@router.post("/oauth/callback", response_model=TokenResponse)
@limiter.limit("10/minute")
async def oauth_callback(request: Request, data: OAuthLoginRequest, db: AsyncSession = Depends(get_db)):
    from app.services.oauth import exchange_google_code, exchange_github_code

    oauth_data = None
    if data.provider == "google":
        oauth_data = await exchange_google_code(
            data.code, settings.google_client_id, settings.google_client_secret,
            f"{settings.frontend_url}/oauth/google/callback",
        )
    elif data.provider == "github":
        oauth_data = await exchange_github_code(data.code, settings.github_client_id, settings.github_client_secret)

    if not oauth_data:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="OAuth authentication failed")

    auth_service = AuthService(db)
    audit = AuditService(db)
    user = await auth_service.get_or_create_oauth_user(
        provider=oauth_data["provider"], provider_user_id=oauth_data["provider_user_id"],
        email=oauth_data.get("email"), access_token=oauth_data.get("access_token"),
        refresh_token=oauth_data.get("refresh_token"),
    )

    access_token, refresh_token = await auth_service.create_tokens(user)
    await audit.log("user.oauth_login", user_id=user.id, ip_address=_get_client_ip(request), details=data.provider)
    return TokenResponse(access_token=access_token, refresh_token=refresh_token)


@router.get("/oauth/accounts", response_model=list[OAuthAccountResponse])
async def list_oauth_accounts(current_user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    auth_service = AuthService(db)
    return await auth_service.get_oauth_accounts(current_user.id)


@router.delete("/oauth/accounts/{oauth_id}", response_model=MessageResponse)
async def unlink_oauth_account(
    oauth_id: str, current_user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db),
):
    auth_service = AuthService(db)
    success = await auth_service.unlink_oauth_account(oauth_id, current_user.id)
    if not success:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="OAuth account not found or cannot unlink the last authentication method",
        )
    return MessageResponse(message="OAuth account unlinked")
