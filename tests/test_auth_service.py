"""Integration tests for AuthService against an in-memory SQLite database."""
import pytest
import pytest_asyncio
from datetime import datetime, timedelta, timezone

from app.services.auth import AuthService
from app.models.user import User, UserRole, RefreshToken
from app.core.security import hash_password, verify_password, decode_token


pytestmark = pytest.mark.asyncio


class TestAuthServiceCreateUser:
    async def test_create_user(self, db_session):
        service = AuthService(db_session)
        user = await service.create_user("new@example.com", "ValidPass1!")
        assert user.email == "new@example.com"
        assert user.is_active is True
        assert user.is_verified is False
        assert user.role == UserRole.USER

    async def test_create_user_hashes_password(self, db_session):
        service = AuthService(db_session)
        user = await service.create_user("new@example.com", "ValidPass1!")
        assert user.hashed_password != "ValidPass1!"
        assert verify_password("ValidPass1!", user.hashed_password) is True

    async def test_create_user_saves_password_history(self, db_session):
        service = AuthService(db_session)
        user = await service.create_user("new@example.com", "ValidPass1!")
        is_in_history = await service._check_password_history(user.id, "ValidPass1!")
        assert is_in_history is True


class TestAuthServiceAuthenticate:
    async def test_authenticate_valid(self, db_session, test_user):
        service = AuthService(db_session)
        user = await service.authenticate_user("test@example.com", "ValidPass1!")
        assert user is not None
        assert user.id == test_user.id

    async def test_authenticate_wrong_password(self, db_session, test_user):
        service = AuthService(db_session)
        user = await service.authenticate_user("test@example.com", "WrongPass1!")
        assert user is None

    async def test_authenticate_nonexistent_user(self, db_session):
        service = AuthService(db_session)
        user = await service.authenticate_user("nobody@example.com", "ValidPass1!")
        assert user is None

    async def test_authenticate_inactive_user(self, db_session):
        service = AuthService(db_session)
        user = await service.create_user("inactive@example.com", "ValidPass1!")
        user.is_active = False
        await db_session.flush()
        result = await service.authenticate_user("inactive@example.com", "ValidPass1!")
        assert result is None

    async def test_account_lockout_after_failed_attempts(self, db_session, test_user):
        service = AuthService(db_session)
        for _ in range(5):
            await service.authenticate_user("test@example.com", "WrongPass1!")

        # Should be locked out even with correct password
        result = await service.authenticate_user("test@example.com", "ValidPass1!")
        assert result is None
        await db_session.refresh(test_user)
        assert test_user.locked_until is not None

    async def test_failed_attempts_reset_on_success(self, db_session, test_user):
        service = AuthService(db_session)
        await service.authenticate_user("test@example.com", "WrongPass1!")
        await service.authenticate_user("test@example.com", "WrongPass1!")

        # Successful login resets counter
        result = await service.authenticate_user("test@example.com", "ValidPass1!")
        assert result is not None
        await db_session.refresh(test_user)
        assert test_user.failed_login_attempts == 0


class TestAuthServiceTokens:
    async def test_create_tokens(self, db_session, test_user):
        service = AuthService(db_session)
        access, refresh = await service.create_tokens(test_user)
        assert isinstance(access, str)
        assert isinstance(refresh, str)

        access_payload = decode_token(access)
        assert access_payload["sub"] == test_user.id
        assert access_payload["type"] == "access"

        refresh_payload = decode_token(refresh)
        assert refresh_payload["sub"] == test_user.id
        assert refresh_payload["type"] == "refresh"

    async def test_refresh_tokens(self, db_session, test_user):
        service = AuthService(db_session)
        _, refresh_token = await service.create_tokens(test_user)

        new_tokens = await service.refresh_tokens(refresh_token)
        assert new_tokens is not None
        new_access, new_refresh = new_tokens
        assert isinstance(new_access, str)
        assert isinstance(new_refresh, str)

    async def test_refresh_token_single_use(self, db_session, test_user):
        service = AuthService(db_session)
        _, refresh_token = await service.create_tokens(test_user)

        # First use should succeed
        await service.refresh_tokens(refresh_token)

        # Second use should fail (reuse detection)
        result = await service.refresh_tokens(refresh_token)
        assert result is None

    async def test_revoke_all_tokens(self, db_session, test_user):
        service = AuthService(db_session)
        _, ref1 = await service.create_tokens(test_user)
        _, ref2 = await service.create_tokens(test_user)

        await service.revoke_all_tokens(test_user.id)

        assert await service.refresh_tokens(ref1) is None
        assert await service.refresh_tokens(ref2) is None


class TestAuthServiceSessions:
    async def test_get_active_sessions(self, db_session, test_user):
        service = AuthService(db_session)
        await service.create_tokens(test_user)
        await service.create_tokens(test_user)

        sessions = await service.get_active_sessions(test_user.id)
        assert len(sessions) == 2

    async def test_revoke_single_token(self, db_session, test_user):
        service = AuthService(db_session)
        await service.create_tokens(test_user)

        sessions = await service.get_active_sessions(test_user.id)
        assert len(sessions) == 1

        success = await service.revoke_single_token(sessions[0].id, test_user.id)
        assert success is True

        sessions_after = await service.get_active_sessions(test_user.id)
        assert len(sessions_after) == 0


class TestAuthServicePasswordHistory:
    async def test_password_reuse_blocked(self, db_session, test_user):
        service = AuthService(db_session)
        # Current password is ValidPass1!, save it to history
        await service._save_password_history(test_user.id, test_user.hashed_password)

        # Change to new password
        result = await service.change_password(test_user, "ValidPass1!", "NewValid2!")
        assert result is True

        # Try to change back to original
        result = await service.change_password(test_user, "NewValid2!", "ValidPass1!")
        assert result is False

    async def test_change_password_wrong_current(self, db_session, test_user):
        service = AuthService(db_session)
        result = await service.change_password(test_user, "WrongCurrent1!", "NewValid2!")
        assert result is False


class TestAuthServiceAccountDeletion:
    async def test_delete_account_correct_password(self, db_session, test_user):
        service = AuthService(db_session)
        result = await service.delete_account(test_user, "ValidPass1!")
        assert result is True

    async def test_delete_account_wrong_password(self, db_session, test_user):
        service = AuthService(db_session)
        result = await service.delete_account(test_user, "WrongPass1!")
        assert result is False


class TestAuthService2FA:
    async def test_enable_2fa(self, db_session, test_user):
        service = AuthService(db_session)
        await service.enable_2fa(test_user, "JBSWY3DPEHPK3PXP")
        await db_session.refresh(test_user)
        assert test_user.is_2fa_enabled is True
        assert test_user.totp_secret == "JBSWY3DPEHPK3PXP"

    async def test_disable_2fa(self, db_session, test_user):
        service = AuthService(db_session)
        await service.enable_2fa(test_user, "JBSWY3DPEHPK3PXP")
        await service.disable_2fa(test_user)
        await db_session.refresh(test_user)
        assert test_user.is_2fa_enabled is False
        assert test_user.totp_secret is None


class TestAuthServiceApiKeys:
    async def test_create_api_key(self, db_session, test_user):
        service = AuthService(db_session)
        api_key, raw_key = await service.create_api_key(test_user.id, "test-key")
        assert api_key.name == "test-key"
        assert api_key.prefix == raw_key[:8]
        assert isinstance(raw_key, str)

    async def test_validate_api_key(self, db_session, test_user):
        service = AuthService(db_session)
        _, raw_key = await service.create_api_key(test_user.id, "test-key")

        user = await service.validate_api_key(raw_key)
        assert user is not None
        assert user.id == test_user.id

    async def test_validate_invalid_api_key(self, db_session):
        service = AuthService(db_session)
        user = await service.validate_api_key("invalid-key-here")
        assert user is None

    async def test_revoke_api_key(self, db_session, test_user):
        service = AuthService(db_session)
        api_key, raw_key = await service.create_api_key(test_user.id, "test-key")

        success = await service.revoke_api_key(api_key.id, test_user.id)
        assert success is True

        user = await service.validate_api_key(raw_key)
        assert user is None

    async def test_list_api_keys(self, db_session, test_user):
        service = AuthService(db_session)
        await service.create_api_key(test_user.id, "key-1")
        await service.create_api_key(test_user.id, "key-2")

        keys = await service.list_api_keys(test_user.id)
        assert len(keys) == 2


class TestAuthServiceEmailVerification:
    async def test_create_and_verify_email(self, db_session):
        service = AuthService(db_session)
        user = await service.create_user("verify@example.com", "ValidPass1!")
        assert user.is_verified is False

        token = await service.create_verification_token(user.id, "email_verification")
        result = await service.verify_email(token)
        assert result is True

        await db_session.refresh(user)
        assert user.is_verified is True

    async def test_verify_invalid_token(self, db_session):
        service = AuthService(db_session)
        result = await service.verify_email("invalid-token")
        assert result is False


class TestAuthServicePasswordReset:
    async def test_reset_password(self, db_session, test_user):
        service = AuthService(db_session)
        token = await service.create_verification_token(test_user.id, "password_reset", hours_valid=1)

        result = await service.reset_password(token, "BrandNew1!")
        assert result is True

        await db_session.refresh(test_user)
        assert verify_password("BrandNew1!", test_user.hashed_password) is True

    async def test_reset_password_invalid_token(self, db_session):
        service = AuthService(db_session)
        result = await service.reset_password("bad-token", "BrandNew1!")
        assert result is False


class TestAuthServiceAdmin:
    async def test_list_users(self, db_session, test_user, admin_user):
        service = AuthService(db_session)
        users = await service.list_users()
        assert len(users) >= 2

    async def test_update_user_role(self, db_session, test_user):
        service = AuthService(db_session)
        updated = await service.update_user_role(test_user.id, "moderator")
        assert updated is not None
        assert updated.role == UserRole.MODERATOR

    async def test_update_user_role_invalid(self, db_session, test_user):
        service = AuthService(db_session)
        result = await service.update_user_role(test_user.id, "nonexistent")
        assert result is None

    async def test_deactivate_user(self, db_session, test_user):
        service = AuthService(db_session)
        user = await service.deactivate_user(test_user.id)
        assert user is not None
        assert user.is_active is False

    async def test_activate_user(self, db_session, test_user):
        service = AuthService(db_session)
        await service.deactivate_user(test_user.id)
        user = await service.activate_user(test_user.id)
        assert user is not None
        assert user.is_active is True
