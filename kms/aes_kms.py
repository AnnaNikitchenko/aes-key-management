"""Password-protected key vault and authenticated AES-256-GCM containers."""

import json
import os
import re
import secrets
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from struct import Struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from filelock import FileLock

VAULT_MAGIC = b"AKV\x01"
HEADER = Struct(">4sB16s12s")
MAGIC = b"AKMS"
VERSION = 2
ITERATIONS = 600_000
MAX_USES = 2**20
MAX_FILE = 64 * 1024 * 1024
TAG_SIZE = 16
LABEL = re.compile(r"[A-Za-z0-9_-]{1,40}")


class KMSError(ValueError):
    """Input or authentication failure safe to display to the user."""


def atomic_write(path, data):
    path = Path(path)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        except BaseException:
            stream.close()
            temporary.unlink(missing_ok=True)
            raise
    try:
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def derive_kek(password, salt):
    return PBKDF2HMAC(
        algorithm=hashes.SHA256(), length=32, salt=salt, iterations=ITERATIONS
    ).derive(password.encode("utf-8"))


class KeyStore:
    """Serialize vault operations across CLI processes using a sidecar lock."""

    def __init__(self, path="kms/keystore.json"):
        self.path = Path(path).resolve()
        self.lock = FileLock(str(self.path) + ".lock", timeout=10)

    def _load(self, password):
        with self.path.open("rb") as stream:
            raw = stream.read(8 * 1024 * 1024 + 1)
        if len(raw) > 8 * 1024 * 1024:
            raise KMSError("Сховище перевищує допустимий розмір.")
        try:
            envelope = json.loads(raw)
            if type(envelope["version"]) is not int or envelope["version"] != 1:
                raise ValueError
            salt = bytes.fromhex(envelope["salt"])
            nonce = bytes.fromhex(envelope["nonce"])
            ciphertext = bytes.fromhex(envelope["ciphertext"])
            if len(salt) != 16 or len(nonce) != 12 or len(ciphertext) < TAG_SIZE:
                raise ValueError
        except (KeyError, TypeError, ValueError, UnicodeError) as exc:
            raise KMSError("Непідтримуваний або пошкоджений формат сховища.") from exc

        kek = derive_kek(password, salt)
        try:
            records = json.loads(AESGCM(kek).decrypt(nonce, ciphertext, VAULT_MAGIC + salt))
        except InvalidTag as exc:
            raise KMSError("Невірний пароль або пошкоджене сховище.") from exc
        return records

    def _save(self, records, salt, kek):
        # A fresh salt at every rewrite gives each vault snapshot its own KEK.
        nonce = secrets.token_bytes(12)
        payload = json.dumps(records, separators=(",", ":")).encode("utf-8")
        ciphertext = AESGCM(kek).encrypt(nonce, payload, VAULT_MAGIC + salt)
        envelope = dict(version=1, salt=salt.hex(), nonce=nonce.hex(),
                        ciphertext=ciphertext.hex())
        raw = (json.dumps(envelope, indent=2) + "\n").encode()
        if len(raw) > 8 * 1024 * 1024:
            raise KMSError("Сховище перевищує допустимий розмір.")
        atomic_write(self.path, raw)

    @staticmethod
    def _active(records, label):
        return next((record for record in records
                     if record["label"] == label and record["state"] == "active"), None)

    def change_key(self, label, password, rotate=False):
        if not LABEL.fullmatch(label):
            raise KMSError("Мітка має містити від 1 до 40 символів A–Z, a–z, 0–9, _ або -.")
        with self.lock:
            if not rotate and not self.path.exists() and len(password) < 15:
                raise KMSError("Для нового сховища потрібен пароль від 15 символів.")
            records = [] if not rotate and not self.path.exists() else self._load(password)
            old = self._active(records, label)
            if rotate and old is None:
                raise KMSError("Активний ключ для ротації відсутній.")
            if not rotate and old is not None:
                raise KMSError("Мітка вже має активний ключ. Використайте key rotate.")
            if old is not None:
                old["state"] = "retiring"
            key_id = secrets.token_hex(16)
            records.append(dict(key_id=key_id, label=label, state="active", uses=0,
                                created=datetime.now(timezone.utc).isoformat(),
                                key=AESGCM.generate_key(bit_length=256).hex()))
            salt = secrets.token_bytes(16)
            self._save(records, salt, derive_kek(password, salt))
        return key_id

    def list_keys(self, password):
        with self.lock:
            records = self._load(password)
        return [{field: record[field] for field in
                 ("key_id", "label", "state", "uses", "created")} for record in records]

    def encrypt(self, data, label, password):
        if len(data) > MAX_FILE:
            raise KMSError("Вхідний файл перевищує 64 МіБ.")
        with self.lock:
            records = self._load(password)
            record = self._active(records, label)
            if record is None:
                raise KMSError("Активний ключ для зазначеної мітки відсутній.")
            if record["uses"] >= MAX_USES:
                raise KMSError("Досягнуто ліміт операцій. Виконайте key rotate.")
            record["uses"] += 1
            salt = secrets.token_bytes(16)
            self._save(records, salt, derive_kek(password, salt))

        nonce = secrets.token_bytes(12)
        header = HEADER.pack(MAGIC, VERSION, bytes.fromhex(record["key_id"]), nonce)
        return header + AESGCM(bytes.fromhex(record["key"])).encrypt(nonce, data, header)

    def decrypt(self, container, password):
        if not HEADER.size + TAG_SIZE <= len(container) <= MAX_FILE + HEADER.size + TAG_SIZE:
            raise KMSError("Невалідна довжина контейнера.")
        header = container[:HEADER.size]
        magic, version, key_id, nonce = HEADER.unpack(header)
        if magic != MAGIC or version != VERSION:
            raise KMSError("Невалідний заголовок або непідтримувана версія.")
        with self.lock:
            records = self._load(password)
            record = next((item for item in records if item["key_id"] == key_id.hex()), None)
        if record is None:
            raise KMSError("Ключ цього контейнера відсутній у сховищі.")
        try:
            return AESGCM(bytes.fromhex(record["key"])).decrypt(
                nonce, container[HEADER.size:], header
            )
        except InvalidTag as exc:
            raise KMSError("Автентифікація контейнера не пройшла.") from exc
