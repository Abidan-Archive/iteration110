# Archive and wiki backups

`services.abidan.backups` creates recovery bundles on the application server.
These can be downloaded with another service.

## Contents and consistency

Each completed directory contains `backup.tar.zst` and `manifest.json`.
The manifest records the capture timestamp, archive size, and SHA-256 checksum.
The archive contains:

- `databases.sql`: both application databases, including routines, events, and triggers.
- `recovery.json`: database names, captured paths, application release directory, and NixOS generation.
- `srv/http/abidanarchive.com/storage`: Archive persistent storage.
- `var/lib/mediawiki`: wiki uploads and persistent state.

The producer stops nginx, both application PHP-FPM pools, and the Laravel queue worker while dumping databases and archiving files.
This causes downtime for both sites for the duration of capture and compression.
Only previously active units are restarted, including after capture failures.
Systemd also runs recovery through `ExecStopPost` if the producer is terminated.
Do not deploy, refresh configuration, run migrations, or manually restart writers during capture.
Add any other writing services to `extraQuiesceServices` and external storage targets to `extraPaths`.
Symlinks are preserved, not followed; data outside the captured paths must be included explicitly.

Bundles do not replace the source repositories or secret recovery material.
Keep independent recovery copies of the SOPS age identity, encrypted secret files, application `APP_KEY`, OIDC signing key, SSH credentials, and any off-site backup encryption keys.
Meilisearch indexes and Redis data are not included; rebuild search indexes after restoration.
If Redis contains durable work rather than disposable cache/session data, define a separate persistence and recovery policy before enabling backups.

## Server setup

Generate a dedicated SSH key for the backup client and store its private key securely on that client.
Authorize only the public key here:

```nix
services.abidan.backups = {
  enable = true;
  authorizedKeys = ["ssh-ed25519 REPLACE_WITH_BACKUP_CLIENT_PUBLIC_KEY"];
  retain = 3;
  # failureUnits = ["your-notification.service"];
};
```

The default timer runs daily at 01:00 in the server's timezone and catches up after downtime.
The `abidan-backup` SSH account can only list completed manifests and fetch archives.
It cannot open a shell, forward connections, execute database commands, or delete backups.
No database password leaves the server; dumps use MariaDB's local root socket authentication.
Changing this account's authentication requires updating the producer accordingly.

Allow disk space for retained compressed bundles plus a new archive and its uncompressed SQL dump.
The producer checks free space while streaming output and aborts capture before consuming its configured `freeReserveBytes` reserve, which defaults to 1 GiB.
This is not a filesystem quota and cannot prevent other processes from filling the disk.
Incomplete work is removed on failure or before the next run.
Completed backups are published by directory rename and rotated only after a successful capture and writer restart.
Server retention is independent of off-site copies, so choose enough history to cover expected connectivity outages.
No remote deletion or local timer can recover bundles already rotated away before being pulled.

## Off-site downloads

Use a separate backup client to download completed bundles over SSH.
Pin the server's host key after verifying it through a trusted connection or console.
The restricted account supports two commands:

- `list`: returns a JSON array of completed manifests containing `version`, `id`, `created_at`, `size`, and `sha256`.
- `fetch BACKUP_ID`: streams that bundle's `backup.tar.zst` to standard output.

```sh
ssh -i BACKUP_KEY abidan-backup@SERVER list
ssh -i BACKUP_KEY abidan-backup@SERVER fetch BACKUP_ID > backup.tar.zst
```

SCP, SFTP, and arbitrary remote commands are not supported.
Download into a private staging directory and verify the size and SHA-256 against the corresponding manifest before accepting a bundle.
Save that manifest as `manifest.json` alongside the archive.
Fetch all unseen bundles rather than only the latest if intermediate recovery points are needed.
Maintain independent client-side retention instead of mirroring server deletions.
Monitor capture timestamps for stale backups, and encrypt off-site storage because bundles contain sensitive application data.

Provision credentials and notification hooks before enabling scheduled backups.
An empty `failureUnits` list means failures are recorded in the journal but do not send notifications.

After deployment, create a manual backup and verify a download before relying on timers:

```sh
sudo systemctl start abidan-backup.service
sudo journalctl -u abidan-backup.service --since '10 minutes ago'
```

## Restore drill

Restore into an isolated host first, using compatible MariaDB, MediaWiki, and application revisions.
Keep application services and workers stopped until database, files, permissions, and secrets are ready.
Do not import these dumps into an active production database.

Verify the archive against its manifest before extraction:

```sh
python3 - <<'PY'
import hashlib
import json
from pathlib import Path
manifest = json.loads(Path("manifest.json").read_text())
archive = Path("backup.tar.zst")
with archive.open("rb") as source:
    checksum = hashlib.file_digest(source, "sha256").hexdigest()
assert archive.stat().st_size == manifest["size"]
assert checksum == manifest["sha256"]
PY
mkdir restore
tar --zstd -xf backup.tar.zst -C restore
```

Inspect `restore/recovery.json` and restore the matching source revisions and secrets.
Import `restore/databases.sql` with an administrator account; it contains `CREATE DATABASE` and `USE` statements for both databases.
Copy the captured storage trees into the configured locations and restore ownership for `abidan` and `mediawiki`.
Recreate database users and grants through the host configuration; system database accounts are not dumped.
Rebuild Laravel's configuration cache, rebuild search indexes, then start services.
Verify Archive login, wiki SSO, uploaded media, edits, and queue processing.
Keep a record of successful restore drills and repeat after significant application or database upgrades.

## Local tests

```sh
python3 -B tests/backups.py
```

These tests exercise publication, retention, disk reserves, restricted reader commands, and writer recovery with mocked services.
When MariaDB tools are available, they also capture and restore both databases on a disposable, socket-only database server.
They do not substitute for a restore drill or measure production downtime and disk requirements.
