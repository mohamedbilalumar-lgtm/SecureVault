import os
import base64
from argon2 import PasswordHasher, exceptions
from argon2.low_level import hash_secret_raw, Type
from cryptography.fernet import Fernet, InvalidToken

class Security:
    def __init__(self):
        self.hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)

    def hash_master(self, master_password):
        return self.hasher.hash(master_password)

    def verify_master(self, master_password, stored_hash):
        try:
            return self.hasher.verify(stored_hash, master_password)
        except (exceptions.VerifyMismatchError, exceptions.VerificationError, exceptions.InvalidHashError):
            return False

    def new_salt(self):
        return os.urandom(16)

    def derive_key(self, master_password, salt):
        raw = hash_secret_raw(
            secret=master_password.encode("utf-8"),
            salt=salt,
            time_cost=3,
            memory_cost=65536,
            parallelism=2,
            hash_len=32,
            type=Type.ID
        )
        return base64.urlsafe_b64encode(raw)

    def encrypt(self, plaintext, key):
        return Fernet(key).encrypt((plaintext or "").encode("utf-8")).decode("ascii")

    def decrypt(self, ciphertext, key):
        try:
            return Fernet(key).decrypt(ciphertext.encode("ascii")).decode("utf-8")
        except (InvalidToken, UnicodeDecodeError, ValueError):
            raise ValueError("Unable to decrypt this record. The key may be incorrect or data may be damaged.")
