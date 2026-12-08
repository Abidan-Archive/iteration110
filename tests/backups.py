"""Run with python3 tests/backups.py; never contacts systemd or MariaDB."""

import contextlib
import importlib.util
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).resolve().parents[1] / "scripts" / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


producer = load("producer", "abidan-backup.py")
reader = load("reader", "abidan-backup-reader.py")


class Backups(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.backups = self.root / "backups"
        self.backups.mkdir()
        self.state = patch.object(producer, "STATE", self.root / "stopped.json")
        self.state.start()
        self.addCleanup(self.state.stop)
        self.cfg = {
            "directory": str(self.backups),
            "retain": 2,
            "freeReserveBytes": 0,
            "units": ["web.service", "worker.service", "inactive.service"],
            "databases": ["abidan", "mediawiki"],
            "socket": "/run/mysqld/mysqld.sock",
            "paths": ["/srv/uploads", "/var/lib/mediawiki"],
            "release": "/srv/current",
        }
        self.commands = []
        self.real_capture = producer.capture
        capture = patch.object(producer, "capture", side_effect=self.fake_capture)
        capture.start()
        self.addCleanup(capture.stop)

    def fake_capture(self, args, destination, reserve):
        self.commands.append(args)
        destination.write_bytes(b"SQL backup" if args[0] == "mariadb-dump" else b"compressed archive")

    def fake_run(self, args, **kwargs):
        self.commands.append(args)
        if args[:3] == ["systemctl", "is-active", "--quiet"]:
            return subprocess.CompletedProcess(args, int(args[-1] == "inactive.service"))
        return subprocess.CompletedProcess(args, 0)

    def test_capture_and_read_only_listing(self):
        with patch.object(producer.subprocess, "run", side_effect=self.fake_run):
            producer.create(self.cfg)
        directories = list(self.backups.iterdir())
        self.assertEqual(len(directories), 1)
        directory = directories[0]
        manifest = json.loads((directory / "manifest.json").read_text())
        self.assertEqual(manifest["sha256"], producer.digest(directory / "backup.tar.zst"))
        self.assertEqual(directory.stat().st_mode & 0o777, 0o750)
        self.assertFalse(producer.STATE.exists())
        self.assertNotIn(["systemctl", "stop", "inactive.service"], self.commands)
        self.assertIn(["systemctl", "start", "web.service"], self.commands)
        self.assertIn(["systemctl", "start", "worker.service"], self.commands)
        with contextlib.redirect_stdout(io.StringIO()) as output:
            reader.serve(self.backups, ["list"])
        self.assertEqual(json.loads(output.getvalue()), [manifest])
        result = subprocess.run(
            [sys.executable, str(Path(reader.__file__)), str(self.backups)],
            env={"SSH_ORIGINAL_COMMAND": f"fetch {manifest['id']}"},
            check=True, capture_output=True,
        )
        self.assertEqual(result.stdout, b"compressed archive")

    def test_dump_failure_resumes_writers_and_does_not_rotate(self):
        old = self.backups / "20200101T000000Z-00000000"
        old.mkdir()

        def fail(args, destination, reserve):
            if args[0] == "mariadb-dump":
                raise subprocess.CalledProcessError(1, args)
            return self.fake_capture(args, destination, reserve)

        with patch.object(producer.subprocess, "run", side_effect=self.fake_run), patch.object(producer, "capture", side_effect=fail):
            with self.assertRaises(subprocess.CalledProcessError):
                producer.create(self.cfg)
        self.assertEqual(list(self.backups.iterdir()), [old])
        self.assertIn(["systemctl", "start", "worker.service"], self.commands)

    def test_recovery_retains_state_on_restart_failure(self):
        producer.STATE.write_text(json.dumps(["web.service", "worker.service"]))
        with patch.object(producer.subprocess, "run", return_value=subprocess.CompletedProcess([], 1)):
            with self.assertRaises(RuntimeError):
                producer.resume()
        self.assertTrue(producer.STATE.exists())
        with patch.object(producer.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)):
            producer.resume()
        self.assertFalse(producer.STATE.exists())

    def test_retention_after_success(self):
        for day in range(1, 4):
            (self.backups / f"2020010{day}T000000Z-00000000").mkdir()
        self.cfg["units"] = []
        with patch.object(producer.subprocess, "run", side_effect=self.fake_run):
            producer.create(self.cfg)
        self.assertEqual(len(list(self.backups.iterdir())), 2)
        self.assertTrue((self.backups / "20200103T000000Z-00000000").exists())

    def test_reader_rejects_shells_paths_and_mutations(self):
        for command in ([], ["sh"], ["fetch", "../secret"], ["fetch", "/etc/shadow"], ["rm", "anything"]):
            with self.subTest(command=command), self.assertRaises(ValueError):
                reader.serve(self.backups, command)

    @unittest.skipUnless(shutil.which("tar") and shutil.which("zstd"), "tar and zstd required")
    def test_real_archive_contains_dump_metadata_and_both_storage_trees(self):
        archive_storage = self.root / "archive-storage"
        wiki_storage = self.root / "wiki-storage"
        archive_storage.mkdir()
        wiki_storage.mkdir()
        (archive_storage / "upload.txt").write_text("archive upload")
        (wiki_storage / "upload.txt").write_text("wiki upload")
        self.cfg["paths"] = [str(archive_storage), str(wiki_storage)]
        real_run = subprocess.run

        def capture(args, destination, reserve):
            if args[0] == "tar":
                return self.real_capture(args, destination, reserve)
            return self.fake_capture(args, destination, reserve)

        with patch.object(producer.subprocess, "run", side_effect=self.fake_run), patch.object(producer, "capture", side_effect=capture):
            producer.create(self.cfg)
        archive = next(self.backups.glob("*/backup.tar.zst"))
        restored = self.root / "restored"
        restored.mkdir()
        real_run(["tar", "--zstd", "-xf", str(archive), "-C", str(restored)], check=True)
        self.assertEqual((restored / "databases.sql").read_bytes(), b"SQL backup")
        self.assertEqual(json.loads((restored / "recovery.json").read_text())["databases"], ["abidan", "mediawiki"])
        for storage, content in ((archive_storage, "archive upload"), (wiki_storage, "wiki upload")):
            self.assertEqual((restored / str(storage).lstrip("/") / "upload.txt").read_text(), content)

    def test_streaming_capture_preserves_disk_reserve(self):
        command = ["python3", "-c", "import sys; sys.stdout.buffer.write(b'x' * 100)"]
        with patch.object(producer.shutil, "disk_usage", return_value=shutil._ntuple_diskusage(1000, 990, 10)):
            with self.assertRaises(RuntimeError):
                self.real_capture(command, self.root / "oversized", 10)
        self.assertEqual((self.root / "oversized").stat().st_size, 0)


@unittest.skipUnless(
    all(shutil.which(binary) for binary in ("mariadbd", "mariadb-install-db", "mariadb-dump", "tar", "zstd")),
    "MariaDB, tar, and zstd required",
)
class DatabaseRestore(unittest.TestCase):
    def test_capture_and_restore_both_databases_on_disposable_socket(self):
        with tempfile.TemporaryDirectory(prefix="abidan-restore-") as directory:
            root = Path(directory)
            data = root / "data"
            subprocess.run(
                ["mariadb-install-db", "--no-defaults", f"--datadir={data}",
                 "--auth-root-authentication-method=normal", "--skip-test-db"],
                check=True, capture_output=True,
            )
            server = subprocess.Popen(
                ["mariadbd", "--no-defaults", f"--datadir={data}",
                 f"--socket={root / 'socket'}", f"--pid-file={root / 'pid'}",
                 f"--log-error={root / 'error.log'}", "--skip-networking",
                 "--innodb-buffer-pool-size=32M"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            client = ["mariadb", "--no-defaults", "--user=root",
                      f"--socket={root / 'socket'}", "--batch", "--skip-column-names"]
            try:
                for _ in range(100):
                    if subprocess.run(client, input=b"SELECT 1;", capture_output=True).returncode == 0:
                        break
                    self.assertIsNone(server.poll())
                    time.sleep(0.1)
                else:
                    self.fail("Disposable database did not start")
                subprocess.run(
                    client,
                    input=b"CREATE DATABASE abidan; CREATE DATABASE mediawiki;"
                          b"CREATE TABLE abidan.uploads (id INT); INSERT INTO abidan.uploads VALUES (42);"
                          b"CREATE TABLE mediawiki.pages (id INT); INSERT INTO mediawiki.pages VALUES (73);",
                    check=True, capture_output=True,
                )
                backups = root / "backups"
                storage = root / "storage"
                backups.mkdir()
                storage.mkdir()
                cfg = {
                    "directory": str(backups), "retain": 2, "units": [],
                    "freeReserveBytes": 0,
                    "databases": ["abidan", "mediawiki"], "socket": str(root / "socket"),
                    "paths": [str(storage)], "release": str(root / "current"),
                }
                with patch.object(producer, "STATE", root / "stopped.json"):
                    producer.create(cfg)
                restored = root / "restore"
                restored.mkdir()
                subprocess.run(
                    ["tar", "--zstd", "-xf", str(next(backups.glob("*/backup.tar.zst"))),
                     "-C", str(restored)], check=True,
                )
                subprocess.run(
                    client, input=b"DROP DATABASE abidan; DROP DATABASE mediawiki;",
                    check=True, capture_output=True,
                )
                subprocess.run(
                    client, input=(restored / "databases.sql").read_bytes(),
                    check=True, capture_output=True,
                )
                result = subprocess.run(
                    client, input=b"SELECT * FROM abidan.uploads; SELECT * FROM mediawiki.pages;",
                    check=True, capture_output=True,
                )
                self.assertEqual(result.stdout.splitlines(), [b"42", b"73"])
            finally:
                server.terminate()
                server.wait(timeout=30)


if __name__ == "__main__":
    unittest.main()
