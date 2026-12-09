"""Reference encrypted vault core. Not a HarmonyOS application; do not use for real passwords."""
import base64
import json
import os
import secrets
import tempfile
import uuid
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

AAD = b"offline-password-vault-reference-v1"
N, R, P = 2**14, 8, 1

class VaultError(Exception):
    pass

def enc(b):
    return base64.b64encode(b).decode("ascii")

def dec(s):
    return base64.b64decode(s, validate=True)

def derive(secret, salt):
    return Scrypt(salt=salt, length=32, n=N, r=R, p=P).derive(secret.encode("utf-8"))

def seal(key, plain):
    nonce = os.urandom(12)
    return {"nonce": enc(nonce), "ciphertext": enc(AESGCM(key).encrypt(nonce, plain, AAD))}

def open_box(key, box):
    return AESGCM(key).decrypt(dec(box["nonce"]), dec(box["ciphertext"]), AAD)

def wrap(data_key, secret):
    salt = os.urandom(16)
    return {"salt": enc(salt), **seal(derive(secret, salt), data_key)}

def unwrap(secret, wrapped):
    return open_box(derive(secret, dec(wrapped["salt"])), wrapped)

def atomic_write(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(prefix=".vault-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, separators=(",", ":"))
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)

class Vault:
    def __init__(self, path, data_key, envelope, records):
        self.path, self._key, self._envelope, self.records = Path(path), data_key, envelope, records

    @classmethod
    def create(cls, path, password):
        if not password:
            raise VaultError("主密码不能为空")
        if Path(path).exists():
            raise VaultError("密码库已存在")
        recovery = secrets.token_urlsafe(32)
        key = os.urandom(32)
        envelope = {"version": 1, "password": wrap(key, password), "recovery": wrap(key, recovery)}
        v = cls(path, key, envelope, [])
        v.save()
        return v, recovery

    @classmethod
    def unlock(cls, path, secret, use_recovery=False):
        try:
            with open(path, encoding="utf-8") as f:
                envelope = json.load(f)
            if envelope["version"] != 1:
                raise VaultError("不支持的密码库版本")
            key = unwrap(secret, envelope["recovery" if use_recovery else "password"])
            records = json.loads(open_box(key, envelope["data"]).decode("utf-8"))
            if not isinstance(records, list):
                raise VaultError("密码库内容无效")
            return cls(path, key, envelope, records)
        except (InvalidTag, KeyError, ValueError, TypeError, UnicodeError) as e:
            raise VaultError("密码或恢复密钥错误，或数据已损坏") from e

    def save(self):
        content = json.dumps(self.records, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self._envelope["data"] = seal(self._key, content)
        atomic_write(self.path, self._envelope)

    def reset_password(self, new_password):
        if not new_password:
            raise VaultError("主密码不能为空")
        self._envelope["password"] = wrap(self._key, new_password)
        self.save()

    def matches(self, site):
        return [r for r in self.records if r["site"].strip().casefold() == site.strip().casefold()]

    def add(self, site, username, password, notes=""):
        if not site.strip():
            raise VaultError("网站或应用名称不能为空")
        entry = {"id": uuid.uuid4().hex, "site": site.strip(), "username": username, "password": password, "notes": notes}
        self.records.append(entry)
        self.save()
        return entry["id"]

    def replace(self, entry_id, site, username, password, notes=""):
        if not site.strip():
            raise VaultError("网站或应用名称不能为空")
        for i, record in enumerate(self.records):
            if record["id"] == entry_id:
                self.records[i] = {"id": entry_id, "site": site.strip(), "username": username, "password": password, "notes": notes}
                self.save()
                return
        raise VaultError("记录不存在")

    def delete(self, entry_id):
        records = [r for r in self.records if r["id"] != entry_id]
        if len(records) == len(self.records):
            raise VaultError("记录不存在")
        self.records = records
        self.save()

    def export_backup(self, destination):
        if Path(destination).resolve() == self.path.resolve():
            raise VaultError("备份路径不能是当前密码库")
        atomic_write(destination, self._envelope)

    @staticmethod
    def generate_password(length=24):
        if length < 16 or length > 128:
            raise VaultError("密码长度必须在 16 到 128 之间")
        alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*_-+="
        return "".join(secrets.choice(alphabet) for _ in range(length))
