"""Capture recovery bundles; systemd's ExecStopPost also runs writer recovery."""

import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import uuid


BACKUP_ID = re.compile(r"\d{8}T\d{6}Z-[0-9a-f]{8}")
STATE = Path("/run/abidan-backup/stopped.json")


def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def resume():
    if not STATE.exists():
        return
    units = json.loads(STATE.read_text())
    # Keep the state until every restart succeeds, so ExecStopPost can retry.
    failed = []
    for unit in reversed(units):
        if subprocess.run(["systemctl", "start", unit]).returncode:
            failed.append(unit)
    if failed:
        raise RuntimeError(f"Could not resume writers: {failed}")
    STATE.unlink()


def digest(path):
    result = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            result.update(block)
    return result.hexdigest()


def sync_directory(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def capture(args, destination, reserve):
    """Bound disk consumption while streaming a dump or compressed archive."""
    with destination.open("wb") as output:
        with subprocess.Popen(args, stdout=subprocess.PIPE) as process:
            try:
                while block := process.stdout.read(1024 * 1024):
                    if shutil.disk_usage(destination.parent).free < reserve + len(block):
                        raise RuntimeError("Backup aborted to preserve free disk space")
                    output.write(block)
                if process.wait() != 0:
                    raise subprocess.CalledProcessError(process.returncode, args)
                output.flush()
                os.fsync(output.fileno())
            except BaseException:
                process.kill()
                process.wait()
                raise


def create(cfg):
    root = Path(cfg["directory"])
    # Only remove our own incomplete work; completed bundles are immutable.
    for path in root.glob(".partial-*"):
        if path.is_dir() and not path.is_symlink():
            shutil.rmtree(path)
    if shutil.disk_usage(root).free < cfg["freeReserveBytes"] + 1024 * 1024:
        raise RuntimeError("Insufficient free disk space for backup capture")
    now = datetime.datetime.now(datetime.timezone.utc)
    backup_id = now.strftime("%Y%m%dT%H%M%SZ-") + uuid.uuid4().hex[:8]
    stage = Path(tempfile.mkdtemp(prefix=".partial-", dir=root))
    try:
        # Record all active writers before stopping any, including partially
        # stopped units if systemctl stop fails or the process is terminated.
        units = [
            unit for unit in dict.fromkeys(cfg["units"])
            if subprocess.run(["systemctl", "is-active", "--quiet", unit]).returncode == 0
        ]
        STATE.write_text(json.dumps(units))
        try:
            for unit in units:
                run("systemctl", "stop", unit)
            payload = stage / "payload"
            payload.mkdir()
            capture(
                [
                    "mariadb-dump", "--no-defaults", "--user=root",
                    "--protocol=socket", f"--socket={cfg['socket']}",
                    "--single-transaction", "--routines", "--events",
                    "--triggers", "--hex-blob", "--databases", *cfg["databases"],
                ],
                payload / "databases.sql",
                cfg["freeReserveBytes"],
            )
            metadata = {
                "id": backup_id,
                "created_at": now.isoformat(),
                "databases": cfg["databases"],
                "paths": cfg["paths"],
                "release": os.path.realpath(cfg["release"]),
                "nixos_generation": os.path.realpath("/run/current-system"),
            }
            (payload / "recovery.json").write_text(json.dumps(metadata, indent=2) + "\n")
            # Do not follow symlinks into Nix stores or unrelated filesystems.
            # Missing paths, unreadable files, or files changing during tar fail
            # the run rather than publishing a silently incomplete backup.
            capture(
                [
                    "tar", "--zstd", "--create", "--file", "-",
                    "--directory", str(payload), "databases.sql", "recovery.json",
                    "--directory", "/", "--",
                    *(path.lstrip("/") for path in cfg["paths"]),
                ],
                stage / "backup.tar.zst",
                cfg["freeReserveBytes"],
            )
        finally:
            resume()
        shutil.rmtree(payload)
        archive = stage / "backup.tar.zst"
        manifest = {
            "version": 1,
            "id": backup_id,
            "created_at": now.isoformat(),
            "size": archive.stat().st_size,
            "sha256": digest(archive),
        }
        with (stage / "manifest.json").open("w") as output:
            output.write(json.dumps(manifest, indent=2) + "\n")
            output.flush()
            os.fsync(output.fileno())
        os.chmod(stage, 0o750)
        # Atomic publication; consumers never see partially written bundles.
        sync_directory(stage)
        stage.rename(root / backup_id)
        sync_directory(root)
        completed = sorted(
            path for path in root.iterdir()
            if BACKUP_ID.fullmatch(path.name) and path.is_dir() and not path.is_symlink()
        )
        for path in completed[:-cfg["retain"]]:
            shutil.rmtree(path)
        print(f"Published {backup_id}", flush=True)
    finally:
        if stage.exists():
            shutil.rmtree(stage)


if __name__ == "__main__":
    configuration = json.loads(Path(sys.argv[2]).read_text())
    if sys.argv[1] == "resume":
        resume()
    elif sys.argv[1] == "create":
        create(configuration)
    else:
        raise SystemExit("Expected create or resume")
