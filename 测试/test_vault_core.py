import json
import tempfile
import unittest
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vault_core import Vault, VaultError

class VaultTests(unittest.TestCase):
    def test_round_trip_recovery_backup_and_duplicate_choice(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "vault.json"
            backup = Path(d) / "backup.json"
            v, recovery = Vault.create(path, "master test password")
            first = v.add("Example.com", "alice", "secret-a", "test")
            self.assertEqual(len(v.matches(" example.COM ")), 1)
            second = v.add("example.com", "bob", "secret-b")
            self.assertEqual(len(v.matches("example.com")), 2)
            v.replace(first, "example.com", "alice", "changed")
            v.delete(second)
            v.export_backup(backup)
            raw = backup.read_text(encoding="utf-8")
            self.assertNotIn("changed", raw)
            self.assertNotIn("alice", raw)
            with self.assertRaises(VaultError): Vault.unlock(path, "bad password")
            recovered = Vault.unlock(backup, recovery, use_recovery=True)
            recovered.reset_password("new test password")
            self.assertEqual(Vault.unlock(backup, "new test password").records[0]["password"], "changed")
            self.assertEqual(Vault.unlock(path, "master test password").records[0]["username"], "alice")

    def test_tampering_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "v"
            v, _ = Vault.create(p, "test master")
            v.add("example", "user", "test")
            envelope = json.loads(p.read_text())
            envelope["data"]["ciphertext"] = envelope["data"]["ciphertext"][:-4] + "AAAA"
            p.write_text(json.dumps(envelope))
            with self.assertRaises(VaultError): Vault.unlock(p, "test master")

    def test_generated_password_and_refuse_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "v"
            Vault.create(p, "test")
            with self.assertRaises(VaultError): Vault.create(p, "test")
            self.assertEqual(len(Vault.generate_password()), 24)
            with self.assertRaises(VaultError): Vault.generate_password(5)

if __name__ == "__main__": unittest.main()
