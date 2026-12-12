from __future__ import annotations

from pydantic import BaseModel, Field, field_validator

MODES = ("ECB", "CBC", "CFB", "OFB", "GCM")
PADDINGS = ("PKCS7", "NONE")
ENCODINGS = ("hex", "utf8", "base64")


class AESValidateRequest(BaseModel):
    candidate_id: str = Field(default="CAND-001", max_length=80)
    key: str = Field(min_length=1, max_length=512, description="Candidate key (masked after validation)")
    key_encoding: str = "hex"
    mode: str = "CBC"
    iv: str | None = Field(default=None, max_length=512)
    iv_encoding: str = "hex"
    padding: str = "PKCS7"
    plaintext: str | None = Field(default=None, max_length=20000)
    plaintext_encoding: str = "utf8"
    ciphertext: str | None = Field(default=None, max_length=40000)
    ciphertext_encoding: str = "hex"
    evidence_id: str | None = None
    notes: str = Field(default="", max_length=2000)

    @field_validator("mode")
    @classmethod
    def _mode(cls, value: str) -> str:
        value = value.upper()
        if value not in MODES:
            raise ValueError(f"mode must be one of {MODES}")
        return value

    @field_validator("padding")
    @classmethod
    def _padding(cls, value: str) -> str:
        value = value.upper()
        if value not in PADDINGS:
            raise ValueError(f"padding must be one of {PADDINGS}")
        return value

    @field_validator("key_encoding", "iv_encoding", "plaintext_encoding", "ciphertext_encoding")
    @classmethod
    def _encoding(cls, value: str) -> str:
        value = value.lower()
        if value not in ENCODINGS:
            raise ValueError(f"encoding must be one of {ENCODINGS}")
        return value
