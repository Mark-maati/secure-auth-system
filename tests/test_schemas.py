"""Unit tests for Pydantic schemas / validation."""
import pytest
from pydantic import ValidationError

from app.schemas.auth import (
    UserCreate,
    PasswordResetConfirm,
    ChangePasswordRequest,
    TotpVerifyRequest,
    DeleteAccountRequest,
    ApiKeyCreateRequest,
    OAuthLoginRequest,
    CursorParams,
)


class TestUserCreate:
    def test_valid_user(self):
        user = UserCreate(email="test@example.com", password="ValidPass1!")
        assert user.email == "test@example.com"

    def test_password_too_short(self):
        with pytest.raises(ValidationError):
            UserCreate(email="test@example.com", password="V1!abc")

    def test_password_no_uppercase(self):
        with pytest.raises(ValidationError):
            UserCreate(email="test@example.com", password="lowercase1!")

    def test_password_no_lowercase(self):
        with pytest.raises(ValidationError):
            UserCreate(email="test@example.com", password="UPPERCASE1!")

    def test_password_no_digit(self):
        with pytest.raises(ValidationError):
            UserCreate(email="test@example.com", password="NoDigitHere!")

    def test_password_no_special_char(self):
        with pytest.raises(ValidationError):
            UserCreate(email="test@example.com", password="NoSpecial1a")

    def test_invalid_email(self):
        with pytest.raises(ValidationError):
            UserCreate(email="not-an-email", password="ValidPass1!")


class TestPasswordResetConfirm:
    def test_valid_reset(self):
        data = PasswordResetConfirm(token="some-token", new_password="NewValid1!")
        assert data.token == "some-token"

    def test_weak_password_rejected(self):
        with pytest.raises(ValidationError):
            PasswordResetConfirm(token="some-token", new_password="weak")


class TestChangePasswordRequest:
    def test_valid_change(self):
        data = ChangePasswordRequest(current_password="OldPass1!", new_password="NewPass1!")
        assert data.current_password == "OldPass1!"

    def test_weak_new_password_rejected(self):
        with pytest.raises(ValidationError):
            ChangePasswordRequest(current_password="OldPass1!", new_password="weak")


class TestTotpVerifyRequest:
    def test_valid_code(self):
        data = TotpVerifyRequest(code="123456")
        assert data.code == "123456"

    def test_code_too_short(self):
        with pytest.raises(ValidationError):
            TotpVerifyRequest(code="12345")

    def test_code_too_long(self):
        with pytest.raises(ValidationError):
            TotpVerifyRequest(code="1234567")


class TestDeleteAccountRequest:
    def test_valid_deletion(self):
        data = DeleteAccountRequest(password="pass", confirmation="DELETE")
        assert data.confirmation == "DELETE"

    def test_wrong_confirmation(self):
        with pytest.raises(ValidationError):
            DeleteAccountRequest(password="pass", confirmation="delete")


class TestApiKeyCreateRequest:
    def test_valid_request(self):
        data = ApiKeyCreateRequest(name="my-key")
        assert data.name == "my-key"
        assert data.expires_in_days is None

    def test_with_expiry(self):
        data = ApiKeyCreateRequest(name="key", expires_in_days=30)
        assert data.expires_in_days == 30

    def test_expiry_too_large(self):
        with pytest.raises(ValidationError):
            ApiKeyCreateRequest(name="key", expires_in_days=999)

    def test_empty_name(self):
        with pytest.raises(ValidationError):
            ApiKeyCreateRequest(name="")


class TestOAuthLoginRequest:
    def test_valid_google(self):
        data = OAuthLoginRequest(provider="google", code="auth-code")
        assert data.provider == "google"

    def test_valid_github(self):
        data = OAuthLoginRequest(provider="github", code="auth-code")
        assert data.provider == "github"

    def test_invalid_provider(self):
        with pytest.raises(ValidationError):
            OAuthLoginRequest(provider="facebook", code="auth-code")


class TestCursorParams:
    def test_defaults(self):
        params = CursorParams()
        assert params.cursor is None
        assert params.limit == 50

    def test_limit_too_large(self):
        with pytest.raises(ValidationError):
            CursorParams(limit=200)
