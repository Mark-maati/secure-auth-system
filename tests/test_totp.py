"""Unit tests for TOTP service."""
import pytest
import pyotp

from app.services.totp import generate_totp_secret, get_totp_provisioning_uri, verify_totp_code


class TestTOTPService:
    def test_generate_secret(self):
        secret = generate_totp_secret()
        assert isinstance(secret, str)
        assert len(secret) == 32  # base32 encoded

    def test_generate_unique_secrets(self):
        s1 = generate_totp_secret()
        s2 = generate_totp_secret()
        assert s1 != s2

    def test_provisioning_uri(self):
        secret = generate_totp_secret()
        uri = get_totp_provisioning_uri(secret, "user@example.com", issuer="TestApp")
        assert "otpauth://totp/" in uri
        assert "secret=" in uri
        assert "issuer=TestApp" in uri

    def test_verify_valid_code(self):
        secret = generate_totp_secret()
        totp = pyotp.TOTP(secret)
        code = totp.now()
        assert verify_totp_code(secret, code) is True

    def test_verify_invalid_code(self):
        secret = generate_totp_secret()
        assert verify_totp_code(secret, "000000") is False

    def test_verify_wrong_secret(self):
        secret1 = generate_totp_secret()
        secret2 = generate_totp_secret()
        totp = pyotp.TOTP(secret1)
        code = totp.now()
        assert verify_totp_code(secret2, code) is False
