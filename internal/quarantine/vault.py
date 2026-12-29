from __future__ import annotations

import hashlib
import os
import stat
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_FORBIDDEN_ROOTS: tuple[str, ...] = ("/proc", "/sys", "/dev")
_NONCE_SIZE: int = 12


class VaultError(Exception):
    """Base error for quarantine vault operations."""


def _isForbidden(path: str) -> bool:
    norm = os.path.normpath(path)
    return any(norm == root or norm.startswith(root + "/") for root in _FORBIDDEN_ROOTS)


def _writeSecureFile(path: str, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.chmod(path, 0o600)
        view = memoryview(data)
        total = 0
        while total < len(data):
            total += os.write(fd, view[total:])
    finally:
        os.close(fd)


@dataclass
class QuarantinedFile:
    ID: str
    OriginalPath: str
    OriginalName: str
    SHA256: str
    FileSize: int
    OriginalMode: int
    VaultFilename: str
    QuarantinedAt: str


class Vault:
    """AES-256-GCM encrypted quarantine vault with 0600 key and vault files."""

    def __init__(self, vault_dir: str) -> None:
        self._vault_dir: str = os.path.abspath(vault_dir)
        os.makedirs(self._vault_dir, mode=0o700, exist_ok=True)
        self._key_path: str = os.path.join(self._vault_dir, "master.key")
        self._key: bytes = self._loadOrCreateKey()

    def _loadOrCreateKey(self) -> bytes:
        if os.path.exists(self._key_path):
            os.chmod(self._key_path, 0o600)
            with open(self._key_path, "rb") as fh:
                key = fh.read()
            if len(key) != 32:
                raise VaultError("Master key tidak valid (harus 32 byte).")
            return key

        key = os.urandom(32)
        _writeSecureFile(self._key_path, key)
        return key

    def Quarantine(self, file_path: str) -> QuarantinedFile:
        norm_path = os.path.normpath(file_path)
        if not os.path.isabs(norm_path) or _isForbidden(norm_path):
            raise ValueError("Path target tidak valid atau berada di direktori terlarang.")

        st = os.lstat(norm_path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise ValueError("Target karantina harus berupa file reguler.")

        with open(norm_path, "rb") as fh:
            plaintext = fh.read()

        sha256 = hashlib.sha256(plaintext).hexdigest()
        item_id = str(uuid.uuid4())
        vault_filename = f"{item_id}.enc"
        vault_path = os.path.join(self._vault_dir, vault_filename)

        nonce = os.urandom(_NONCE_SIZE)
        ciphertext = AESGCM(self._key).encrypt(nonce, plaintext, None)
        _writeSecureFile(vault_path, nonce + ciphertext)

        try:
            os.unlink(norm_path)
        except Exception:
            if os.path.exists(vault_path):
                os.unlink(vault_path)
            raise

        return QuarantinedFile(
            ID=item_id,
            OriginalPath=norm_path,
            OriginalName=os.path.basename(norm_path),
            SHA256=sha256,
            FileSize=st.st_size,
            OriginalMode=stat.S_IMODE(st.st_mode),
            VaultFilename=vault_filename,
            QuarantinedAt=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        )

    def Restore(self, vault_filename: str, original_path: str, original_mode: int) -> None:
        norm_dest = os.path.normpath(original_path)
        if not os.path.isabs(norm_dest) or _isForbidden(norm_dest):
            raise ValueError("Path tujuan restore tidak valid.")
        if os.path.lexists(norm_dest):
            raise FileExistsError(f"File tujuan sudah ada: {norm_dest}")

        vault_path = os.path.join(self._vault_dir, os.path.basename(vault_filename))
        with open(vault_path, "rb") as fh:
            blob = fh.read()
        if len(blob) <= _NONCE_SIZE:
            raise VaultError("Format file karantina rusak.")

        nonce, ciphertext = blob[:_NONCE_SIZE], blob[_NONCE_SIZE:]
        plaintext = AESGCM(self._key).decrypt(nonce, ciphertext, None)

        parent = os.path.dirname(norm_dest)
        if parent:
            os.makedirs(parent, exist_ok=True)
        fd = os.open(norm_dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            view = memoryview(plaintext)
            total = 0
            while total < len(plaintext):
                total += os.write(fd, view[total:])
        finally:
            os.close(fd)

        os.chmod(norm_dest, original_mode or 0o644)
        os.unlink(vault_path)

    def Delete(self, vault_filename: str) -> None:
        vault_path = os.path.join(self._vault_dir, os.path.basename(vault_filename))
        if os.path.exists(vault_path):
            os.unlink(vault_path)
