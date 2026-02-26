import hashlib
import logging
import secrets
from datetime import datetime, timedelta, timezone

from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.user import User, RefreshToken, VerificationToken, PasswordHistory, ApiKey, OAuthAccount
from app.core.security import (
    hash_password,
    verify_password,
    create_access_token,
    create_refresh_token,
    decode_token,
    generate_verification_token,
)
from app.core.encryption import encrypt_value, decrypt_value

logger = logging.getLogger(__name__)

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_DURATION_MINUTES = 15
PASSWORD_HISTORY_LIMIT = 5


class AuthService:
    def __init__(self, db: AsyncSession):
        self.db = db

    async def get_user_by_email(self, email: str) -> User | None:
        result = await self.db.execute(select(User).where(User.email == email))
        return result.scalar_one_or_none()

    async def get_user_by_id(self, user_id: str) -> User | None:
        result = await self.db.execute(select(User).where(User.id == user_id))
        return result.scalar_one_or_none()

    async def create_user(self, email: str, password: str) -> User:
        hashed = hash_password(password)
        user = User(email=email, hashed_password=hashed)
        self.db.add(user)
        await self.db.flush()
        await self.db.refresh(user)

        self.db.add(PasswordHistory(user_id=user.id, hashed_password=hashed))
        await self.db.flush()

        logger.info("User registered: %s", user.id)
        return user

    def _is_account_locked(self, user: User) -> bool:
        if not user.locked_until:
            return False
        if user.locked_until > datetime.now(timezone.utc):
            return True
        user.failed_login_attempts = 0
        user.locked_until = None
        return False

    async def _record_failed_login(self, user: User) -> None:
        user.failed_login_attempts += 1
        if user.failed_login_attempts >= MAX_FAILED_ATTEMPTS:
            user.locked_until = datetime.now(timezone.utc) + timedelta(minutes=LOCKOUT_DURATION_MINUTES)
            logger.warning("Account locked due to %d failed attempts: %s", user.failed_login_attempts, user.id)
        await self.db.flush()

    async def authenticate_user(self, email: str, password: str) -> User | None:
        user = await self.get_user_by_email(email)
        if not user:
            return None

        if self._is_account_locked(user):
            logger.warning("Login attempt on locked account: %s", user.id)
            return None

        if not verify_password(password, user.hashed_password):
            await self._record_failed_login(user)
            return None

        if not user.is_active:
            return None

        user.failed_login_attempts = 0
        user.locked_until = None
        await self.db.flush()
        return user

    async def create_tokens(self, user: User) -> tuple[str, str]:
        access_token = create_access_token({"sub": user.id, "role": user.role.value})
        refresh_token_str, expires_at = create_refresh_token({"sub": user.id})

        refresh_token = RefreshToken(
            token=refresh_token_str,
            user_id=user.id,
            expires_at=expires_at,
        )
        self.db.add(refresh_token)

        user.last_login = datetime.now(timezone.utc)
        await self.db.flush()

        return access_token, refresh_token_str

    def _create_2fa_interim_token(self, user_id: str) -> str:
        """Create a short-lived token that can only be used for 2FA verification."""
        return create_access_token(
            {"sub": user_id, "type": "2fa_interim", "purpose": "2fa_verification"},
            expires_delta=timedelta(minutes=5),
        )

    async def refresh_tokens(self, refresh_token_str: str) -> tuple[str, str] | None:
        payload = decode_token(refresh_token_str)
        if not payload or payload.get("type") != "refresh":
            return None

        result = await self.db.execute(
            select(RefreshToken).where(RefreshToken.token == refresh_token_str)
        )
        db_token = result.scalar_one_or_none()
        if not db_token:
            return None

        if db_token.revoked:
            logger.warning("Refresh token reuse detected for user: %s", db_token.user_id)
            await self.revoke_all_tokens(db_token.user_id)
            return None

        if db_token.expires_at <= datetime.now(timezone.utc):
            return None

        # Enforce absolute session lifetime
        from app.config import settings
        max_lifetime = timedelta(days=settings.max_session_lifetime_days)
        if db_token.created_at + max_lifetime <= datetime.now(timezone.utc):
            logger.info("Absolute session lifetime exceeded for user: %s", db_token.user_id)
            db_token.revoked = True
            await self.db.flush()
            return None

        db_token.revoked = True

        user = await self.get_user_by_id(payload["sub"])
        if not user or not user.is_active:
            return None

        return await self.create_tokens(user)

    async def revoke_all_tokens(self, user_id: str) -> None:
        result = await self.db.execute(
            select(RefreshToken).where(
                RefreshToken.user_id == user_id,
                RefreshToken.revoked == False,
            )
        )
        tokens = result.scalars().all()
        for token in tokens:
            token.revoked = True
        logger.info("All refresh tokens revoked for user: %s", user_id)

    async def revoke_single_token(self, token_id: str, user_id: str) -> bool:
        result = await self.db.execute(
            select(RefreshToken).where(
                RefreshToken.id == token_id,
                RefreshToken.user_id == user_id,
                RefreshToken.revoked == False,
            )
        )
        db_token = result.scalar_one_or_none()
        if not db_token:
            return False
        db_token.revoked = True
        await self.db.flush()
        return True

    async def get_active_sessions(self, user_id: str) -> list[RefreshToken]:
        result = await self.db.execute(
            select(RefreshToken).where(
                RefreshToken.user_id == user_id,
                RefreshToken.revoked == False,
                RefreshToken.expires_at > datetime.now(timezone.utc),
            ).order_by(RefreshToken.created_at.desc())
        )
        return list(result.scalars().all())

    async def create_verification_token(self, user_id: str, token_type: str, hours_valid: int = 24) -> str:
        token = generate_verification_token()
        expires_at = datetime.now(timezone.utc) + timedelta(hours=hours_valid)
        verification = VerificationToken(
            token=token, user_id=user_id, token_type=token_type, expires_at=expires_at,
        )
        self.db.add(verification)
        await self.db.flush()
        return token

    async def verify_token(self, token: str, token_type: str) -> VerificationToken | None:
        result = await self.db.execute(
            select(VerificationToken).where(
                VerificationToken.token == token,
                VerificationToken.token_type == token_type,
                VerificationToken.used == False,
                VerificationToken.expires_at > datetime.now(timezone.utc),
            )
        )
        return result.scalar_one_or_none()

    async def verify_email(self, token: str) -> bool:
        verification = await self.verify_token(token, "email_verification")
        if not verification:
            return False
        user = await self.get_user_by_id(verification.user_id)
        if not user:
            return False
        user.is_verified = True
        verification.used = True
        await self.db.flush()
        logger.info("Email verified for user: %s", user.id)
        return True

    # --- Password history ---

    async def _check_password_history(self, user_id: str, new_password: str) -> bool:
        result = await self.db.execute(
            select(PasswordHistory)
            .where(PasswordHistory.user_id == user_id)
            .order_by(PasswordHistory.created_at.desc())
            .limit(PASSWORD_HISTORY_LIMIT)
        )
        for entry in result.scalars().all():
            if verify_password(new_password, entry.hashed_password):
                return True
        return False

    async def _save_password_history(self, user_id: str, hashed: str) -> None:
        self.db.add(PasswordHistory(user_id=user_id, hashed_password=hashed))
        await self.db.flush()

    async def reset_password(self, token: str, new_password: str) -> bool:
        verification = await self.verify_token(token, "password_reset")
        if not verification:
            return False
        user = await self.get_user_by_id(verification.user_id)
        if not user:
            return False
        if await self._check_password_history(user.id, new_password):
            return False
        hashed = hash_password(new_password)
        user.hashed_password = hashed
        verification.used = True
        await self._save_password_history(user.id, hashed)
        await self.revoke_all_tokens(user.id)
        await self.db.flush()
        logger.info("Password reset for user: %s", user.id)
        return True

    async def change_password(self, user: User, current_password: str, new_password: str) -> bool:
        if not verify_password(current_password, user.hashed_password):
            return False
        if await self._check_password_history(user.id, new_password):
            return False
        hashed = hash_password(new_password)
        user.hashed_password = hashed
        await self._save_password_history(user.id, hashed)
        await self.revoke_all_tokens(user.id)
        await self.db.flush()
        logger.info("Password changed for user: %s", user.id)
        return True

    # --- Account deletion ---

    async def delete_account(self, user: User, password: str) -> bool:
        if not verify_password(password, user.hashed_password):
            return False
        await self.db.delete(user)
        await self.db.flush()
        logger.info("Account deleted: %s", user.id)
        return True

    # --- 2FA ---

    async def store_pending_totp_secret(self, user: User, secret: str) -> None:
        """Store encrypted TOTP secret as pending (not yet confirmed)."""
        user.pending_totp_secret = encrypt_value(secret)
        await self.db.flush()

    async def get_pending_totp_secret(self, user: User) -> str | None:
        if not user.pending_totp_secret:
            return None
        return decrypt_value(user.pending_totp_secret)

    async def enable_2fa(self, user: User, totp_secret: str) -> None:
        user.totp_secret = encrypt_value(totp_secret)
        user.is_2fa_enabled = True
        user.pending_totp_secret = None
        await self.db.flush()
        logger.info("2FA enabled for user: %s", user.id)

    def get_decrypted_totp_secret(self, user: User) -> str | None:
        if not user.totp_secret:
            return None
        return decrypt_value(user.totp_secret)

    async def disable_2fa(self, user: User) -> None:
        user.totp_secret = None
        user.pending_totp_secret = None
        user.is_2fa_enabled = False
        await self.db.flush()
        logger.info("2FA disabled for user: %s", user.id)

    # --- API Keys ---

    async def create_api_key(self, user_id: str, name: str, expires_in_days: int | None = None) -> tuple[ApiKey, str]:
        raw_key = secrets.token_urlsafe(32)
        prefix = raw_key[:8]
        key_hash = hashlib.sha256(raw_key.encode()).hexdigest()

        expires_at = None
        if expires_in_days:
            expires_at = datetime.now(timezone.utc) + timedelta(days=expires_in_days)

        api_key = ApiKey(
            user_id=user_id, key_hash=key_hash, name=name, prefix=prefix, expires_at=expires_at,
        )
        self.db.add(api_key)
        await self.db.flush()
        await self.db.refresh(api_key)
        logger.info("API key created for user: %s", user_id)
        return api_key, raw_key

    async def validate_api_key(self, raw_key: str) -> User | None:
        key_hash = hashlib.sha256(raw_key.encode()).hexdigest()
        result = await self.db.execute(
            select(ApiKey).where(ApiKey.key_hash == key_hash, ApiKey.is_active == True)
        )
        api_key = result.scalar_one_or_none()
        if not api_key:
            return None
        if api_key.expires_at and api_key.expires_at <= datetime.now(timezone.utc):
            return None
        api_key.last_used_at = datetime.now(timezone.utc)
        await self.db.flush()
        return await self.get_user_by_id(api_key.user_id)

    async def list_api_keys(self, user_id: str) -> list[ApiKey]:
        result = await self.db.execute(
            select(ApiKey).where(ApiKey.user_id == user_id).order_by(ApiKey.created_at.desc())
        )
        return list(result.scalars().all())

    async def revoke_api_key(self, key_id: str, user_id: str) -> bool:
        result = await self.db.execute(
            select(ApiKey).where(ApiKey.id == key_id, ApiKey.user_id == user_id)
        )
        api_key = result.scalar_one_or_none()
        if not api_key:
            return False
        api_key.is_active = False
        await self.db.flush()
        return True

    # --- OAuth ---

    async def get_or_create_oauth_user(
        self, provider: str, provider_user_id: str, email: str | None,
        access_token: str | None, refresh_token: str | None = None,
    ) -> User:
        encrypted_access = encrypt_value(access_token) if access_token else None
        encrypted_refresh = encrypt_value(refresh_token) if refresh_token else None

        result = await self.db.execute(
            select(OAuthAccount).where(
                OAuthAccount.provider == provider,
                OAuthAccount.provider_user_id == provider_user_id,
            )
        )
        oauth_account = result.scalar_one_or_none()

        if oauth_account:
            if encrypted_access:
                oauth_account.access_token = encrypted_access
            if encrypted_refresh:
                oauth_account.refresh_token = encrypted_refresh
            await self.db.flush()
            return await self.get_user_by_id(oauth_account.user_id)

        user = None
        if email:
            user = await self.get_user_by_email(email)

        if not user:
            user = User(
                email=email or f"{provider}_{provider_user_id}@oauth.local",
                hashed_password=hash_password(secrets.token_urlsafe(32)),
                is_verified=True,
            )
            self.db.add(user)
            await self.db.flush()
            await self.db.refresh(user)

        self.db.add(OAuthAccount(
            user_id=user.id, provider=provider, provider_user_id=provider_user_id,
            provider_email=email, access_token=encrypted_access, refresh_token=encrypted_refresh,
        ))
        await self.db.flush()
        logger.info("OAuth account linked: %s/%s for user: %s", provider, provider_user_id, user.id)
        return user

    async def get_oauth_accounts(self, user_id: str) -> list[OAuthAccount]:
        result = await self.db.execute(
            select(OAuthAccount).where(OAuthAccount.user_id == user_id)
        )
        return list(result.scalars().all())

    async def unlink_oauth_account(self, oauth_id: str, user_id: str) -> bool:
        # Prevent unlinking the last auth method
        accounts = await self.get_oauth_accounts(user_id)
        user = await self.get_user_by_id(user_id)
        if not user:
            return False

        # Check if this is the only auth method (no password set means OAuth-only)
        has_password = not user.hashed_password.startswith("$2b$") or len(accounts) > 1
        target = next((a for a in accounts if a.id == oauth_id), None)
        if not target:
            return False

        if len(accounts) <= 1 and not has_password:
            return False

        await self.db.delete(target)
        await self.db.flush()
        return True

    # --- Admin ---

    async def update_user_role(self, user_id: str, new_role: str) -> User | None:
        from app.models.user import UserRole
        try:
            role = UserRole(new_role)
        except ValueError:
            return None
        user = await self.get_user_by_id(user_id)
        if not user:
            return None
        user.role = role
        await self.db.flush()
        await self.db.refresh(user)
        logger.info("Role updated to %s for user: %s", new_role, user_id)
        return user

    async def list_users(self, skip: int = 0, limit: int = 50) -> list[User]:
        result = await self.db.execute(
            select(User).offset(skip).limit(limit).order_by(User.created_at.desc())
        )
        return list(result.scalars().all())

    async def list_users_cursor(self, cursor: str | None = None, limit: int = 50) -> tuple[list[User], str | None]:
        query = select(User).order_by(User.created_at.desc()).limit(limit + 1)
        if cursor:
            query = query.where(User.created_at < datetime.fromisoformat(cursor))
        result = await self.db.execute(query)
        users = list(result.scalars().all())
        next_cursor = None
        if len(users) > limit:
            users = users[:limit]
            next_cursor = users[-1].created_at.isoformat()
        return users, next_cursor

    async def deactivate_user(self, user_id: str) -> User | None:
        user = await self.get_user_by_id(user_id)
        if not user:
            return None
        user.is_active = False
        await self.revoke_all_tokens(user_id)
        await self.db.flush()
        await self.db.refresh(user)
        logger.info("User deactivated: %s", user_id)
        return user

    async def activate_user(self, user_id: str) -> User | None:
        user = await self.get_user_by_id(user_id)
        if not user:
            return None
        user.is_active = True
        user.failed_login_attempts = 0
        user.locked_until = None
        await self.db.flush()
        await self.db.refresh(user)
        logger.info("User activated: %s", user_id)
        return user
