# Iteration110 Server Config
This repository defines the NixOS server for [Abidan Archive](https://abidanarchive.com) and its [MediaWiki](https://wiki.abidanarchive.com).
It manages nginx, PHP-FPM, background workers, databases, search, monitoring, and SOPS-encrypted secrets.
The Laravel application is maintained in [`Abidan-Archive/archive`](https://github.com/Abidan-Archive/archive) and deployed separately through GitHub Actions.

## Layout

- `configuration.nix`: imports host modules and selects the production environment.
- `flake.nix` / `flake.lock`: package sources and pinned application environment.
- `settings.nix`: application/domain names, paths, deployment user, and Laravel PHP package.
- `modules/system.nix`: boot, networking, SSH, host tools, and Nix maintenance.
- `modules/users.nix`: deployment and application users/groups.
- `modules/secrets.nix`: SOPS declarations, ownership, and secret templates.
- `modules/nginx.nix`: virtual hosts, redirects, TLS, and status endpoint.
- `modules/archive.nix`: Laravel PHP-FPM, queue worker, storage directories, and OIDC environment paths.
- `modules/databases.nix`: MariaDB, Meilisearch, and Redis.
- `modules/backups.nix`: optional database and persistent-file recovery bundles; see [backup setup and restoration](docs/backups.md).
- `modules/monitoring.nix`: Linode Longview.
- `modules/mediawiki.nix`: wiki, extensions, OIDC login, and username-sync logging.
- `mediawiki/AbidanUsernameSync`: login-time username synchronization extension and disposable SQLite integration tests.
- `docs/mediawiki-spoilers.md`: editor guide to spoiler blocks and collapsible sections.

Keep `system.stateVersion` at the installation's original value unless deliberately changing compatibility defaults; it is not the package release version.

## SOPS-managed OpenID Connect keys

Edit secrets with `sops secrets.yaml`; never commit plaintext values.
This requires the pre-authorized sops age key to access.
Wiki login requires these fields, with `ABIDAN_OIDC_PRIVATE_KEY` stored as a multiline RSA private PEM:

| SOPS field | Purpose | Runtime reader |
| --- | --- | --- |
| `ABIDAN_OIDC_PRIVATE_KEY` | RS256 ID-token signing key | `abidan`, mode `0400` |
| `MEDIAWIKI_OAUTH_CLIENT_SECRET` | Shared OIDC client secret | `mediawiki`, mode `0400`; SOPS renders a separate `0400` copy for `abidan` |
| `MEDIAWIKI_INIT_ADMIN_PW` | Initial wiki bootstrap admin password | `mediawiki`, mode `0400` |

Generate a new PEM from the Laravel development shell with:

```sh
php artisan oauth:keys --show
```

This prints only a newly generated PEM and does not write/replace a key file.
Use a private local terminal, not CI or a recorded/shared console.
Save the output in the encrypted SOPS field.
If retaining an existing production signing key, import that existing PEM instead of generating a replacement.

SOPS installs the private key at `/run/secrets/ABIDAN_OIDC_PRIVATE_KEY` and the Laravel client-secret copy at `/run/secrets/rendered/ABIDAN_OAUTH_CLIENT_SECRET`.
The wiki reads the shared source secret from `/run/secrets/MEDIAWIKI_OAUTH_CLIENT_SECRET`.
No PEM is copied into `/srv`, a deployment artifact, or the Nix store as plaintext.
Relevant services restart when these SOPS-managed files change.

The host appends its canonical URLs and OIDC runtime-file paths to the SOPS-rendered `abidan.env`.
Each release links `.env` to `/etc/abidan/runtime.env`, and PHP-FPM and the queue also receive these host-owned values from NixOS:

```dotenv
APP_URL=https://abidanarchive.com
MEDIAWIKI_URL=https://wiki.abidanarchive.com
MEDIAWIKI_REDIRECT_URI=https://wiki.abidanarchive.com/wiki/Special:PluggableAuthLogin
OAUTH_PRIVATE_KEY_PATH=/run/secrets/ABIDAN_OIDC_PRIVATE_KEY
OAUTH_CLIENT_MEDIAWIKI_SECRET_FILE=/run/secrets/rendered/ABIDAN_OAUTH_CLIENT_SECRET
```

The application reads the client-secret file at request time, so the secret is not embedded in Laravel's cached configuration.
A configured but missing file does not fall back to a stale plaintext `.env` value.
Local development can still use `OAUTH_CLIENT_MEDIAWIKI_SECRET` and `php artisan oauth:keys` with local storage.

## Managed production environment

`abidan-config-refresh.service` atomically rebuilds Laravel's configuration cache as the application user, then reloads PHP-FPM and restarts the queue.
Changes to the SOPS-rendered `.env` trigger it after a NixOS rebuild.
The encrypted dotenv file comes from the pinned application repository.

See **[production environment management](docs/production-environment.md)**
for preserving `APP_KEY`, storing the encrypted environment in the application repository, pinning it in NixOS, and enabling `services.abidan.environment`.
The deployment workflow uses a narrow passwordless service trigger; no sudo password is passed through GitHub Actions.

## Deploy

For deployment-account setup, GitHub Actions configuration, release permissions, and rollback, see [deployment maintenance](docs/deployment-hardening.md).

1. Ensure the declared SOPS fields exist and the host's age identity is available at `/home/telariel/.config/sops/age/keys.txt`.
2. Review input changes and back up stateful services before upgrading, then build:

   ```sh
   nix build .#nixosConfigurations.abidan.config.system.build.toplevel --no-link
   ```

3. Apply the host configuration, substituting the correct SSH connection:

   ```sh
   nixos-rebuild -j auto switch --flake .#abidan \
     --target-host USER@HOSTNAME --verbose --use-remote-sudo
   ```

4. Deploy application changes through the application's `prod` workflow.
   `/etc/abidan/runtime.env` must exist before application deployment.
   For environment-only changes, update `abidan-environment` and rebuild the host; no application release is required.
5. Test discovery at `https://abidanarchive.com/.well-known/openid-configuration`, public keys at `https://abidanarchive.com/oauth/jwks`, and login at `https://wiki.abidanarchive.com/wiki/Special:UserLogin`.
   Then change an Archive username and reauthenticate to check the wiki rename.

Use the Git-filtered `.#abidan` form and track new module/extension files before building.
Do not use `path:.` here: it includes ignored backups, development state, and Git history in the source copied into the Nix store.
The remote SSH user needs wheel permissions.

## Operational constraints

- **Back up before stateful upgrades.** A NixOS generation rollback does not roll back database or index formats.
  Review MariaDB upgrade requirements and Meilisearch dump/import procedures, including application-client compatibility.
- **DNS and TLS:** virtual hosts using ACME HTTP-01 require DNS pointing to this server and public access to port 80.
  Any CAA records must permit Let's Encrypt.
  IPv6 is disabled; do not publish AAAA records pointing to an unreachable address.
  The apex domain uses Linode DNS validation with the SOPS-managed `ACME_KEY`.
- **Wiki state:** MediaWiki uses the local `mediawiki` database and `/var/lib/mediawiki`; include both in backups.
  Existing local wiki users are not automatically linked by email or username.
- **Wiki administration needs an Archive-backed account.** Local wiki login is disabled, including the bootstrap admin's password login.
  Archive's verified `wiki_roles` claim maps `wiki_admin` to `sysop` and `wiki_moderator` to `moderator`.
  Assignments and removals take effect on the next wiki login; the Archive ACL owns privileged membership.
  See `mediawiki/AbidanUsernameSync/README.md` for details.
- **SSO sessions remain separate.** Archive logout does not invalidate an existing wiki session; username changes synchronize at the next wiki login.
  Rename sources are maintained in this repository under `mediawiki/AbidanUsernameSync`.
- **Release permissions:** application code and the `current` symlink belong to the deployer.
  Shared storage and writable caches belong to the application group.
  Run Artisan as `abidan`, not root.
