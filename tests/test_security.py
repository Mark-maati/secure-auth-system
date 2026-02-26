"""Unit tests for core security functions."""
import pytest
from datetime import timedelta

from app.core.security import (
    hash_password,
    verify_password,
    create_access_token,
    create_refresh_token,
    decode_token,
    generate_verification_token,
)


class TestPasswordHashing:
    def test_hash_password_returns_hash(self):
        hashed = hash_password("TestPassword1!")
        assert hashed != "TestPassword1!"
        assert hashed.startswith("$2b$")

    def test_verify_password_correct(self):
        hashed = hash_password("TestPassword1!")
        assert verify_password("TestPassword1!", hashed) is True

    def test_verify_password_incorrect(self):
        hashed = hash_password("TestPassword1!")
        assert verify_password("WrongPassword1!", hashed) is False

    def test_different_passwords_different_hashes(self):
        hash1 = hash_password("Password1!")
        hash2 = hash_password("Password2!")
        assert hash1 != hash2

    def test_same_password_different_hashes(self):
        """Bcrypt uses random salts, so same input produces different hashes."""
        hash1 = hash_password("SamePassword1!")
        hash2 = hash_password("SamePassword1!")
        assert hash1 != hash2
        assert verify_password("SamePassword1!", hash1) is True
        assert verify_password("SamePassword1!", hash2) is True


class TestJWTTokens:
    def test_create_access_token(self):
        token = create_access_token({"sub": "user-123", "role": "user"})
        assert isinstance(token, str)
        assert len(token) > 0

    def test_decode_access_token(self):
        token = create_access_token({"sub": "user-123", "role": "user"})
        payload = decode_token(token)
        assert payload is not None
        assert payload["sub"] == "user-123"
        assert payload["role"] == "user"
        assert payload["type"] == "access"

    def test_create_refresh_token(self):
        token, expires_at = create_refresh_token({"sub": "user-123"})
        assert isinstance(token, str)
        assert expires_at is not None

    def test_decode_refresh_token(self):
        token, _ = create_refresh_token({"sub": "user-123"})
        payload = decode_token(token)
        assert payload is not None
        assert payload["sub"] == "user-123"
        assert payload["type"] == "refresh"
        assert "jti" in payload

    def test_decode_invalid_token(self):
        payload = decode_token("invalid.token.here")
        assert payload is None

    def test_decode_empty_token(self):
        payload = decode_token("")
        assert payload is None

    def test_access_token_custom_expiry(self):
        token = create_access_token({"sub": "user-123"}, expires_delta=timedelta(minutes=5))
        payload = decode_token(token)
        assert payload is not None
        assert payload["sub"] == "user-123"


class TestVerificationToken:
    def test_generate_verification_token(self):
        token = generate_verification_token()
        assert isinstance(token, str)
        assert len(token) > 20

    def test_tokens_are_unique(self):
        t1 = generate_verification_token()
        t2 = generate_verification_token()
        assert t1 != t2
