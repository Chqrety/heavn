from __future__ import annotations

import hashlib
import os
import stat
import tempfile
import unittest

from internal.quarantine.vault import Vault


class TestVault(unittest.TestCase):
    def test_quarantine_encrypts_0600_and_restores_exact_sha256(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vault_dir = os.path.join(tmp, "vault")
            target = os.path.join(tmp, "sample.sh")
            payload = b"#!/bin/sh\necho benign\n"
            with open(target, "wb") as fh:
                fh.write(payload)
            os.chmod(target, 0o750)

            vault = Vault(vault_dir)
            key_mode = stat.S_IMODE(os.stat(os.path.join(vault_dir, "master.key")).st_mode)
            self.assertEqual(key_mode, 0o600)

            q = vault.Quarantine(target)
            self.assertFalse(os.path.exists(target))

            enc_path = os.path.join(vault_dir, q.VaultFilename)
            self.assertEqual(stat.S_IMODE(os.stat(enc_path).st_mode), 0o600)
            with open(enc_path, "rb") as fh:
                enc_bytes = fh.read()
            self.assertNotIn(b"benign", enc_bytes)

            # Conflict when destination already exists
            with open(target, "wb") as fh:
                fh.write(b"blocker")
            with self.assertRaises(FileExistsError):
                vault.Restore(q.VaultFilename, target, q.OriginalMode)
            os.unlink(target)

            vault.Restore(q.VaultFilename, target, q.OriginalMode)
            self.assertTrue(os.path.exists(target))
            self.assertFalse(os.path.exists(enc_path))
            self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o750)
            with open(target, "rb") as fh:
                restored = fh.read()
            self.assertEqual(hashlib.sha256(restored).hexdigest(), q.SHA256)

    def test_delete_removes_vault_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vault_dir = os.path.join(tmp, "vault")
            target = os.path.join(tmp, "bad.txt")
            with open(target, "wb") as fh:
                fh.write(b"secret")

            vault = Vault(vault_dir)
            q = vault.Quarantine(target)
            enc_path = os.path.join(vault_dir, q.VaultFilename)
            self.assertTrue(os.path.exists(enc_path))

            vault.Delete(q.VaultFilename)
            self.assertFalse(os.path.exists(enc_path))


if __name__ == "__main__":
    _ = unittest.main()
