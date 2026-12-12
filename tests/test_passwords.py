"""Password hashing unit tests."""

from __future__ import annotations

from forenx.app.security.passwords import hash_password, validate_password_strength, verify_password


def test_hash_password_is_bcrypt_rounds_12_not_plaintext():
    hashed = hash_password("ForenX-Admin-2026")
    assert hashed != "ForenX-Admin-2026"
    assert hashed.startswith("$2b$12$")
    assert verify_password("ForenX-Admin-2026", hashed) is True
    assert verify_password("ForenX-Admin-2027", hashed) is False


def test_sha256_prehash_supports_long_passwords():
    long_password = "Aa1" + "x" * 500  # > 72 bytes must not break bcrypt
    hashed = hash_password(long_password)
    assert verify_password(long_password, hashed) is True
    assert verify_password(long_password + "x", hashed) is False


def test_verify_password_rejects_empty_and_malformed():
    assert verify_password("", "$2b$12$abc") is False
    assert verify_password("x", "not-a-bcrypt-hash") is False
    assert verify_password("x", "") is False


def test_validate_password_strength():
    assert validate_password_strength("ForenX-Admin-2026") == []
    assert validate_password_strength("short")  # too short, missing uppercase/digit
    assert validate_password_strength("alllowercase123456")  # missing uppercase
    assert validate_password_strength("NOLOWERCASE123456")  # missing lowercase
    assert validate_password_strength("NoDigitsNoDigits")  # missing digit
