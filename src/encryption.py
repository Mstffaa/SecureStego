
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidTag


# Konfigurasi
SALT_SIZE = 16
NONCE_SIZE = 12
KEY_SIZE = 32
ITERATIONS = 600_000


def derive_key(password, salt):
    """Mengubah password menjadi kunci AES 256-bit."""

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=ITERATIONS,
    )

    return kdf.derive(password.encode("utf-8"))


def encrypt_message(message, password):
    """Mengenkripsi pesan menggunakan AES-256-GCM."""

    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)

    key = derive_key(password, salt)

    aes = AESGCM(key)

    ciphertext = aes.encrypt(
        nonce,
        message.encode("utf-8"),
        None
    )

    return {
        "salt": salt,
        "nonce": nonce,
        "ciphertext": ciphertext
    }


def decrypt_message(encrypted_data, password):
    """Mengembalikan ciphertext menjadi pesan asli."""

    key = derive_key(password, encrypted_data["salt"])

    aes = AESGCM(key)

    plaintext = aes.decrypt(
        encrypted_data["nonce"],
        encrypted_data["ciphertext"],
        None
    )

    return plaintext.decode("utf-8")

