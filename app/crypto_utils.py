"""
Lightweight field-level encryption for personal data at rest.

POC key management: the Fernet key is read from the KYC_ENCRYPTION_KEY env
var, or generated once and persisted to `secret.key` on first run. In
production this MUST come from a proper secrets manager / KMS, not a file
on disk next to the database.
"""
import os
from cryptography.fernet import Fernet

_KEY_PATH = os.path.join(os.path.dirname(__file__), "..", "secret.key")


def _load_or_create_key() -> bytes:
    env_key = os.environ.get("KYC_ENCRYPTION_KEY")
    if env_key:
        return env_key.encode()
    if os.path.exists(_KEY_PATH):
        with open(_KEY_PATH, "rb") as f:
            return f.read()
    key = Fernet.generate_key()
    with open(_KEY_PATH, "wb") as f:
        f.write(key)
    return key


_fernet = Fernet(_load_or_create_key())


def encrypt(value: str) -> str:
    if value is None:
        return None
    return _fernet.encrypt(value.encode()).decode()


def decrypt(token: str) -> str:
    if token is None:
        return None
    return _fernet.decrypt(token.encode()).decode()
