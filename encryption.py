"""AES-256-GCM encryption for sensitive customer data at rest.

Key management: the 32-byte key is read from the SECUREVAULT_ENCRYPTION_KEY
environment variable (base64-encoded). It is never hardcoded. For the local
demo, if the variable is missing, a key file is generated in
database/.secret_key (excluded from version control by .gitignore) so the
project runs locally; in production the key would live in a KMS/HSM.
"""
import base64
import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

BASE_DIR = Path(__file__).resolve().parent
_KEY_FILE = BASE_DIR / "database" / ".secret_key"


def generate_key() -> str:
    """Generate a fresh 256-bit key, returned base64-encoded."""
    return base64.b64encode(AESGCM.generate_key(bit_length=256)).decode()


def _load_key() -> bytes:
    env_key = os.environ.get("SECUREVAULT_ENCRYPTION_KEY")
    if env_key:
        key = base64.b64decode(env_key)
        if len(key) != 32:
            raise ValueError("SECUREVAULT_ENCRYPTION_KEY must decode to 32 bytes (AES-256).")
        return key
    # Local-demo fallback: persist a generated key outside source code.
    if _KEY_FILE.exists():
        return base64.b64decode(_KEY_FILE.read_text().strip())
    _KEY_FILE.parent.mkdir(parents=True, exist_ok=True)
    encoded = generate_key()
    _KEY_FILE.write_text(encoded)
    try:
        os.chmod(_KEY_FILE, 0o600)
    except OSError:
        pass
    return base64.b64decode(encoded)


def encrypt_text(plaintext: str, aad: str = None) -> str:
    """Encrypt text; returns base64(nonce || ciphertext || GCM tag).

    aad (associated data) binds the ciphertext to its context, e.g.
    "3:national_id" — swapping ciphertext between customers/columns
    then fails GCM verification instead of decrypting silently.
    """
    aesgcm = AESGCM(_load_key())
    nonce = os.urandom(12)  # 96-bit nonce, unique per encryption
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode(), aad.encode() if aad else None)
    return base64.b64encode(nonce + ciphertext).decode()


def decrypt_text(encoded: str, aad: str = None) -> str:
    """Decrypt and verify the GCM authentication tag.

    Raises ValueError if the ciphertext was tampered with or the key is wrong,
    so callers can fail gracefully instead of showing corrupted data.
    """
    try:
        raw = base64.b64decode(encoded)
        nonce, ciphertext = raw[:12], raw[12:]
        return AESGCM(_load_key()).decrypt(nonce, ciphertext, aad.encode() if aad else None).decode()
    except (InvalidTag, ValueError, IndexError) as exc:
        raise ValueError("Decryption failed: data may have been tampered with.") from exc
