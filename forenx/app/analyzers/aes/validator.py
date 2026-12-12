"""Controlled AES laboratory validation.

This module validates candidate keys ONLY against laboratory plaintext /
ciphertext supplied by the investigator. It never searches a system for keys,
never derives keys from real credentials and never authenticates anywhere.
"""

from __future__ import annotations

import base64
import binascii
import hmac

from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

try:  # cryptography >= 49 moved CFB/OFB to the decrepit namespace
    from cryptography.hazmat.decrepit.ciphers import modes as _decrepit_modes

    _CFB = _decrepit_modes.CFB
    _OFB = _decrepit_modes.OFB
except (ImportError, AttributeError):  # pragma: no cover - older cryptography
    _CFB = modes.CFB
    _OFB = modes.OFB

from ...utils.jsonutil import key_fingerprint, mask_secret

VALID_KEY_LENGTHS = (16, 24, 32)  # bytes -> AES-128 / AES-192 / AES-256
MODE_IV_LENGTH = {"CBC": 16, "CFB": 16, "OFB": 16, "GCM": 12, "ECB": 0}


class AESValidationError(ValueError):
    pass


def decode_value(value: str | None, encoding: str) -> bytes:
    if value is None or value == "":
        return b""
    encoding = (encoding or "utf8").lower()
    try:
        if encoding == "hex":
            cleaned = value.strip().replace(" ", "").replace("0x", "").replace("\n", "")
            return bytes.fromhex(cleaned)
        if encoding == "base64":
            return base64.b64decode(value.strip(), validate=True)
        return value.encode("utf-8")
    except (ValueError, binascii.Error) as exc:
        raise AESValidationError(f"Invalid {encoding} input") from exc


def _pad(data: bytes, padding: str) -> bytes:
    if padding == "NONE":
        if len(data) % 16 != 0:
            raise AESValidationError("Plaintext length must be a multiple of 16 bytes when padding is NONE")
        return data
    padder = sym_padding.PKCS7(128).padder()
    return padder.update(data) + padder.finalize()


def _unpad(data: bytes, padding: str) -> bytes:
    if padding == "NONE":
        return data
    unpadder = sym_padding.PKCS7(128).unpadder()
    return unpadder.update(data) + unpadder.finalize()


def _cipher(mode: str, key: bytes, iv: bytes | None):
    mode = mode.upper()
    if mode == "ECB":
        return Cipher(algorithms.AES(key), modes.ECB())
    if not iv:
        raise AESValidationError(f"{mode} mode requires an IV/nonce")
    expected = MODE_IV_LENGTH.get(mode, 16)
    if len(iv) != expected:
        raise AESValidationError(f"{mode} requires a {expected}-byte IV/nonce (received {len(iv)})")
    mapping = {"CBC": modes.CBC, "CFB": _CFB, "OFB": _OFB}
    if mode not in mapping:
        raise AESValidationError(f"Unsupported mode: {mode}")
    return Cipher(algorithms.AES(key), mapping[mode](iv))


def validate_candidate(
    key_value: str,
    key_encoding: str = "hex",
    mode: str = "CBC",
    iv_value: str | None = None,
    iv_encoding: str = "hex",
    padding: str = "PKCS7",
    plaintext: str | None = None,
    plaintext_encoding: str = "utf8",
    ciphertext: str | None = None,
    ciphertext_encoding: str = "hex",
) -> dict:
    """Validate a candidate key against known laboratory plaintext/ciphertext.

    A key is valid only when the cryptographic operation reproduces the known
    value exactly. Correct key length alone is never sufficient.
    """
    mode = (mode or "CBC").upper()
    padding = (padding or "PKCS7").upper()
    result: dict = {
        "valid": False,
        "result": "error",
        "direction": None,
        "algorithm": "AES",
        "mode": mode,
        "padding": padding,
        "key_length": 0,
        "masked_key": mask_secret(key_value),
        "key_fingerprint": key_fingerprint(key_value or ""),
        "iv_present": bool(iv_value),
        "error": None,
        "details": {},
    }

    try:
        key = decode_value(key_value, key_encoding)
        if len(key) not in VALID_KEY_LENGTHS:
            raise AESValidationError(
                f"Key is {len(key)} bytes; AES requires 16, 24 or 32 bytes (128/192/256-bit)"
            )
        result["key_length"] = len(key) * 8

        if not plaintext and not ciphertext:
            raise AESValidationError("Provide known plaintext and/or ciphertext from the laboratory reference")
        if not plaintext or not ciphertext:
            raise AESValidationError(
                "Both known plaintext and known ciphertext are required to prove a candidate key"
            )

        plain_bytes = decode_value(plaintext, plaintext_encoding)
        cipher_bytes = decode_value(ciphertext, ciphertext_encoding)
        iv = decode_value(iv_value, iv_encoding) if iv_value else None

        if mode == "GCM":
            if not iv:
                raise AESValidationError("GCM requires a nonce")
            aesgcm = AESGCM(key)
            try:
                decrypted = aesgcm.decrypt(iv, cipher_bytes, None)
                direction = "decrypt"
            except Exception:
                encrypted = aesgcm.encrypt(iv, plain_bytes, None)
                direction = "encrypt"
                matches = hmac.compare_digest(encrypted, cipher_bytes)
                result.update(
                    valid=matches,
                    result="valid" if matches else "invalid",
                    direction=direction,
                    details={"match": matches, "ciphertext_length": len(cipher_bytes)},
                )
                return result
            matches = hmac.compare_digest(decrypted, plain_bytes)
            result.update(
                valid=matches,
                result="valid" if matches else "invalid",
                direction=direction,
                details={"match": matches, "ciphertext_length": len(cipher_bytes)},
            )
            return result

        cipher = _cipher(mode, key, iv)
        # Decryption direction
        try:
            decryptor = cipher.decryptor()
            decrypted = decryptor.update(cipher_bytes) + decryptor.finalize()
            decrypted = _unpad(decrypted, padding)
            matches = hmac.compare_digest(decrypted, plain_bytes)
            result.update(
                valid=matches,
                result="valid" if matches else "invalid",
                direction="decrypt",
                details={"match": matches, "ciphertext_length": len(cipher_bytes)},
            )
            return result
        except Exception as decrypt_error:
            # Encryption direction fallback
            try:
                encryptor = _cipher(mode, key, iv).encryptor()
                encrypted = encryptor.update(_pad(plain_bytes, padding)) + encryptor.finalize()
                matches = hmac.compare_digest(encrypted, cipher_bytes)
                result.update(
                    valid=matches,
                    result="valid" if matches else "invalid",
                    direction="encrypt",
                    details={"match": matches, "ciphertext_length": len(cipher_bytes)},
                )
                return result
            except Exception as encrypt_error:
                raise AESValidationError(
                    f"Cryptographic operation failed ({decrypt_error}; {encrypt_error})"
                ) from encrypt_error
    except AESValidationError as exc:
        result["error"] = str(exc)
        return result
    except Exception as exc:  # never leak key material
        result["error"] = f"Validation error: {type(exc).__name__}"
        return result
