import hashlib
import base64
import hmac
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from app.config import settings

def indicator_hash(value: str, type: str = "") -> str:
    canonical = value.strip().lower()
    return hmac.new(settings.indicator_pepper.encode(), (type + ":" + canonical).encode(), hashlib.sha256).hexdigest()

class StorageCipher:
    @classmethod
    def from_settings(cls):
        """ENCRYPTION_KEY is a URL-safe base64 encoding of exactly 32 bytes."""
        try:
            raw = settings.encryption_key
            key = base64.b64decode(raw + "=" * (-len(raw) % 4), altchars=b"-_", validate=True)
        except (ValueError, TypeError):
            raise ValueError("ENCRYPTION_KEY must encode 32 bytes") from None
        return cls(key)

    def __init__(self, key: bytes):
        if len(key) != 32:
            raise ValueError("AES-256 requires a 32-byte key")
        self.aes = AESGCM(key)

    def encrypt(self, plaintext: bytes, associated_data: bytes = b"") -> bytes:
        nonce = os.urandom(12)
        return nonce + self.aes.encrypt(nonce, plaintext, associated_data)

    def decrypt(self, ciphertext: bytes, associated_data: bytes = b"") -> bytes:
        return self.aes.decrypt(ciphertext[:12], ciphertext[12:], associated_data)
