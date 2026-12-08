"""Minimal, read-only forced SSH command: list manifests or fetch one archive."""

import json
import os
from pathlib import Path
import re
import shlex
import shutil
import sys


BACKUP_ID = re.compile(r"\d{8}T\d{6}Z-[0-9a-f]{8}")


def serve(root, command):
    if command == ["list"]:
        manifests = []
        for path in sorted(root.iterdir()):
            if BACKUP_ID.fullmatch(path.name) and path.is_dir() and not path.is_symlink():
                manifests.append(json.loads((path / "manifest.json").read_text()))
        print(json.dumps(manifests))
    elif len(command) == 2 and command[0] == "fetch" and BACKUP_ID.fullmatch(command[1]):
        path = root / command[1]
        if path.is_symlink():
            raise ValueError("Invalid backup directory")
        with (path / "backup.tar.zst").open("rb") as source:
            shutil.copyfileobj(source, sys.stdout.buffer)
    else:
        raise ValueError("Only list and fetch BACKUP_ID are permitted")


if __name__ == "__main__":
    try:
        serve(Path(sys.argv[1]), shlex.split(os.environ.get("SSH_ORIGINAL_COMMAND", "")))
    except (OSError, ValueError) as error:
        print(str(error), file=sys.stderr)
        raise SystemExit(1)
