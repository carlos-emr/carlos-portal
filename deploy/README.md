# Production deployment

- **Covers:** deploying one clinic's portal: the image, the environment files, the database roles,
  migrations, preflight, upgrades and rollback.
- **For:** operators.
- **Source of truth:** `scripts/production-deploy`, the `*.env.example` files in this folder,
  `carlos_patient_portal/deploy/` and `carlos_patient_portal/preflight.py`.
- **Last verified:** against main `062a65d93c3`, 8 Dec 2026.

This deployment runs one clinic's portal as two long-lived processes: the FastAPI web service and
the durable outbound-message worker. They use separate environment files so the worker does not
receive web-only identity, audit, internal-API, SMS, or unlock-secret credentials. A one-shot
migration process uses the schema-owner database role, and a second one-shot process reapplies the
audit-table grants. PostgreSQL remains external so patient data can use managed encryption,
backups, point-in-time recovery, and restore tooling.

The same immutable image runs every portal process. `scripts/production-deploy` refuses a mutable
image tag, applies migrations and database grants, runs the real-data preflight, and verifies the
authenticated readiness endpoint after rollout. Mutating commands also hold a nonblocking host lock
at `/run/carlos-patient-portal/deploy.lock` so overlapping operator or scheduler runs fail
before changing the database or containers. When run as root the script creates that directory
(mode 0700); another account must set `PORTAL_DEPLOY_LOCK_FILE` to a file in a directory it owns.
The script refuses any lock whose directory is writable by other accounts or belongs to a third
account, and any lock file that is a link or belongs to a third account, so a local user cannot
hold or redirect the lock (never use the sticky, world-writable `/var/lock`). Run every mutating
command as one account so they share one lock.

Before introducing patient information, complete the per-clinic evidence record in
[`REAL_DATA_READINESS.md`](REAL_DATA_READINESS.md). The automated preflight covers live application
and database controls; the record covers external delivery, recovery, privacy, security, and
operational controls that a container cannot verify.

## Prerequisites

- Docker Engine with the Compose v2 plugin.
- A dedicated managed PostgreSQL 16 database with TLS certificate verification and tested PITR or
  backups. The portal owns its `public` schema and does not share it with another application.
- Pre-created, distinct LOGIN roles for schema ownership, runtime, and audit maintenance, without
  administrator attributes or inherited memberships, plus a separately controlled, non-superuser
  database-admin LOGIN role that directly owns the database and connects without `SET ROLE`. Grant
  the schema owner only `CREATE, USAGE` on `public`, and grant that role directly—and no other
  roles—to the database admin so it can reconcile grants and default privileges without a
  superuser login. The web and outbox credentials must use the runtime role. Provider-managed
  administrator roles require an explicit compatibility check against these ownership and
  membership requirements before selection.
- Host nginx (or an equivalent edge) terminating TLS and proxying to `127.0.0.1:8090`. Start with
  `carlos_patient_portal/deploy/nginx.conf`, replace its example hostname, certificate paths, and
  exact CARLOS source CIDRs, then run `nginx -t` before reloading it.
- SMTP and SMS provider credentials and CARLOS's Ed25519 public assertion keyring.
- The CARLOS clinic-footer provider, its derived read credential, and private durable footer
  storage. Follow [clinic email footer setup](../docs/clinic-email-footer.md) for web, outbox and
  preflight, including the `PORTAL_EMAIL_FOOTER_AUDIT_DIR` bind mount.
- A deployment secret manager capable of writing root-readable files with mode `0600`.

The host nginx source address inside the default Compose bridge is `172.30.80.1`. The supplied
environment and Compose defaults trust only that address. If `PORTAL_DOCKER_SUBNET` changes, set
`PORTAL_TRUSTED_PROXY_CIDR` to the exact new bridge gateway `/32` (or `/128` for IPv6) before
deployment. Compose supplies the same value to Uvicorn and the application's trust policy; wildcard
or multi-address proxy trust is rejected.

## Getting the HTTPS certificate

The portal must be served over HTTPS with a certificate that browsers and myCarlos trust. A
self-signed certificate does not work: patients' browsers warn, and myCarlos refuses the connection.
The steps below use the example hostname `portal.example.ca`; replace it everywhere with your own.

**CARLOS pins this certificate's key, so a renewal must keep the key.** CARLOS refuses to talk to
a portal whose certificate key is not in its `patient_portal.certificate.pins` (it sends nothing,
not even its service token, to a key that does not match, and has no fallback to certificate
authority trust). Certbot generates a **new private key at every renewal** by default (about every
60 days), which changes the pinned key: at the first renewal every CARLOS call (sending documents,
device approval, delivery sync, invitations) would fail until someone adds the new pin to CARLOS.
Two ways to avoid that:

- **Keep the key across renewals (the simple way, used in the commands below).** Issue with
  `--reuse-key --key-type ecdsa`; certbot then renews with the same key, so the pin taken from that
  key once stays valid. Take the pin from the key file on this host, never from a live connection,
  a browser or an online checker (a pin read off the network pins whoever answered):

  ```bash
  sudo openssl pkey -in /etc/letsencrypt/live/portal.example.ca/privkey.pem -pubout -outform DER \
    | openssl dgst -sha256 -binary | openssl base64 -A | sed 's/^/sha256\//'
  ```

  Put the printed `sha256/...` value in CARLOS's `patient_portal.certificate.pins` (comma-separated
  when there are several) **before** the first send.

  **A certificate already issued without `--reuse-key`** keeps the key it has now: turning reuse
  on does not change the key, so the pin you compute from today's key file stays valid. On certbot
  2.3 or later run `sudo certbot reconfigure --cert-name portal.example.ca --reuse-key` (it changes
  the renewal settings without renewing); on an older certbot the next renewal must carry the flag,
  `sudo certbot renew --cert-name portal.example.ca --reuse-key --force-renewal`, which renews with
  the current key and records the setting. Leave `--key-type` out of both: since certbot 2.0,
  asking for a different key type together with `--reuse-key` is an error. Either way, check
  afterwards that `/etc/letsencrypt/renewal/portal.example.ca.conf` has `reuse_key = True` and
  that the pin command above still prints the pin CARLOS has.

  **Changing the key on purpose** (an RSA key you want to replace with ECDSA, or a key you no
  longer trust) is a rotation, and the order matters, because nginx must not serve the new key
  before CARLOS knows its pin:
  1. `sudo certbot certonly --cert-name portal.example.ca --nginx --new-key --reuse-key --key-type
     ecdsa --force-renewal` **with no `--deploy-hook`** (`--new-key` makes one new key, and
     `--reuse-key` keeps it at later renewals; nginx keeps serving the old certificate). Check
     first that no hook of the renewal reloads nginx on its own: the `deploy_hook` and
     `renew_hook` lines of `/etc/letsencrypt/renewal/portal.example.ca.conf` and the scripts in
     `/etc/letsencrypt/renewal-hooks/deploy/`; if one does, take it out for this one run.
  2. Compute the new pin from `/etc/letsencrypt/live/portal.example.ca/privkey.pem` with the
     command above (the file now holds the new key, even though nginx does not serve it yet).
  3. Add that pin to CARLOS's `patient_portal.certificate.pins` **beside the old one** and apply
     it.
  4. Only then `sudo systemctl reload nginx`, send a document to a FAKE test device to check
     CARLOS still reaches the portal, and later remove the old pin (see the runbook).
- **A key the clinic generates and keeps (the way CARLOS's runbook recommends).** One key and a
  certificate request kept in a fixed place, with a pre-generated standby key, so a rotation or a
  compromise is a file rename plus a pin change made in the same window. This is the setup to choose
  if the key may ever have to change on a schedule you do not control. Follow CARLOS's
  `docs/patient-portal-tls-runbook.md` ("Patient portal TLS pin runbook"), which also covers who
  owns the certificate and the pins, the drill, and moving a portal that already serves a certbot
  key to this setup.

Whichever you choose, give ONE named person both the certificate and CARLOS's pins, rehearse a
renewal (`sudo certbot renew --dry-run` and a real send afterwards), and alert on the certificate
expiry (step 5) and on CARLOS being unable to reach the portal: a pin mismatch looks, from the
portal side, like CARLOS silently stopping.

1. **A domain name and its DNS record.** Choose the hostname patients will use (for example
   `portal.example.ca`, a name under a domain the clinic controls). Create an `A` record (and an `AAAA`
   record if the host has an IPv6 address) pointing it at the host that runs nginx, and wait for it to
   resolve (`dig +short portal.example.ca`). Ports 80 and 443 must be reachable from the internet:
   Let's Encrypt checks control of the name over port 80, now and at every renewal, even though
   patients only use 443.
2. **Put the hostname into the nginx file.** In your copy of `carlos_patient_portal/deploy/nginx.conf`,
   replace `portal.example.invalid` in every `server_name` and in the redirect (the supplied file uses
   an `.invalid` name on purpose, so it cannot be mistaken for a real one), and enable the file.
   **On a fresh host `nginx -t` now fails**, because the supplied `ssl_certificate` and
   `ssl_certificate_key` paths (`/etc/nginx/tls/patient-portal.fullchain.pem` and `.key`) do not exist
   yet, and certbot's nginx plugin needs a configuration that loads. Bootstrap in one of two ways:

   - **A short-lived placeholder pair** at those two paths, only so that `nginx -t` passes and nginx
     loads the file. Delete it once step 3 has replaced the paths, and never serve patients with it:

     ```bash
     sudo install -d -m 0755 /etc/nginx/tls
     sudo openssl req -x509 -nodes -newkey rsa:2048 -days 2 -subj "/CN=portal.example.ca" \
       -keyout /etc/nginx/tls/patient-portal.key -out /etc/nginx/tls/patient-portal.fullchain.pem
     sudo chmod 0600 /etc/nginx/tls/patient-portal.key
     ```

   - **Or get the first certificate before enabling the file**, with `sudo certbot certonly
     --standalone -d portal.example.ca --reuse-key --key-type ecdsa` (`--reuse-key --key-type ecdsa`
     keeps the key across renewals so CARLOS's pin survives them, see above; certbot runs its own
     listener on port 80, so nginx must not
     be using port 80 at that moment), then set the two paths in the file to
     `/etc/letsencrypt/live/portal.example.ca/fullchain.pem` and `.../privkey.pem`. That certificate's
     renewal is remembered as the standalone listener, which cannot bind port 80 while nginx runs, and
     running step 3's command on it only reinstalls the certificate without changing how it renews.
     Decide how renewal will work **before** the first issuance, because nginx is not running yet:

     - **Certbot 2.3.0 or later** (check `certbot --version`; older distribution packages have no
       `reconfigure`): issue it plainly, and once nginx is up switch its renewal to the nginx plugin:

       ```bash
       sudo certbot reconfigure --cert-name portal.example.ca --nginx --deploy-hook "systemctl reload nginx"
       ```

       It re-runs a dry run with the new settings and saves them only if that succeeds. The dry run
       can prompt, so in a script add `-n` (`--non-interactive`).
     - **An older certbot, or if you accept a short outage at each renewal:** put the hooks on the
       **first** issuance, so every renewal stops and starts nginx itself:

       ```bash
       sudo certbot certonly --standalone -d portal.example.ca --reuse-key --key-type ecdsa --pre-hook "systemctl stop nginx" --post-hook "systemctl start nginx"
       ```

       If the certificate already exists, running that again offers to keep it, and keeping saves no
       hooks: choose "Renew & replace" (one more issuance against Let's Encrypt's rate limits), or
       add `pre_hook = systemctl stop nginx` and `post_hook = systemctl start nginx` under
       `[renewalparams]` in `/etc/letsencrypt/renewal/portal.example.ca.conf`.

     Then check renewal in step 4.

   Then run `sudo nginx -t` and reload nginx.
3. **A free Let's Encrypt certificate with certbot's nginx plugin.** Install certbot and its nginx
   plugin from your operating system's packages (or from certbot's own instructions), then run:

   ```bash
   sudo certbot --nginx -d portal.example.ca --reuse-key --key-type ecdsa
   ```

   Certbot finds the `server` blocks for that name, obtains the certificate and replaces the
   `ssl_certificate` and `ssl_certificate_key` paths in `nginx.conf` with
   `/etc/letsencrypt/live/portal.example.ca/fullchain.pem` and `.../privkey.pem`. Review what it
   changed (`git diff`, or compare with the supplied file). Certbot normally also adds
   `include /etc/letsencrypt/options-ssl-nginx.conf;` (and sometimes an `ssl_dhparam` line) to the
   `server` block. **Remove those lines**: that file sets `ssl_protocols`, `ssl_ciphers`,
   `ssl_session_*` and `ssl_prefer_server_ciphers`, which the supplied block already sets, and nginx
   does not let two lines for the same directive compete: `nginx -t` fails with "directive is
   duplicate". Keep the supplied TLS and logging settings, then run `sudo nginx -t`, reload nginx and
   delete the placeholder pair if you made one.

   If you would rather not have certbot edit the file, use the form that only obtains the
   certificate, set the two paths yourself, and give it a deploy hook so nginx is reloaded when the
   certificate is renewed (without an installer, a renewed certificate would sit on disk while nginx
   keeps serving the old one until it expires):

   ```bash
   sudo certbot certonly --nginx -d portal.example.ca --reuse-key --key-type ecdsa --deploy-hook "systemctl reload nginx"
   ```

   Whichever form you used, compute the pin now (command above) and add it to CARLOS **before** the
   first send, then check with a CARLOS "Patient Portal" page load that CARLOS accepts it.
4. **Automatic renewal.** Certbot's default is 90-day certificates (Let's Encrypt has announced
   shorter lifetimes, so check the current figure). The certbot package installs a systemd timer
   that tries to renew twice a day and, by certbot's default, renews when 30 days or fewer remain.
   With `--nginx` the plugin reloads nginx afterwards; with `certonly` the deploy hook above does.
   Check that the timer exists, and that renewal works, now and not on the last day:

   ```bash
   systemctl list-timers | grep certbot
   sudo certbot renew --dry-run
   ```

   After the first real renewal (and after any change to how the certificate is issued) recompute the
   pin from the key file and confirm it is **unchanged** and still in CARLOS's
   `patient_portal.certificate.pins`; a changed pin means the key was not reused, and CARLOS has
   stopped reaching the portal. `sudo certbot certificates` shows the renewal settings, and the
   renewal file `/etc/letsencrypt/renewal/portal.example.ca.conf` should hold `reuse_key = True`.

   A package without a timer (some minimal images) needs a cron or systemd timer you write
   yourself running `certbot renew`. Do not count on expiry reminder emails from Let's Encrypt:
   they are no longer sent, so monitor the date yourself (next step).
5. **Verify the live certificate, its chain and its expiry date.** From any machine, not the
   server itself:

   ```bash
   echo | openssl s_client -connect portal.example.ca:443 -servername portal.example.ca -verify_hostname portal.example.ca -verify_return_error 2>&1 | grep -E "Verify return code|subject=|issuer="
   echo | openssl s_client -connect portal.example.ca:443 -servername portal.example.ca 2>/dev/null | openssl x509 -noout -subject -issuer -dates
   echo | openssl s_client -connect portal.example.ca:443 -servername portal.example.ca 2>/dev/null | openssl x509 -noout -checkend 1209600 && echo "valid for at least 14 more days"
   ```

   The first shows `Verify return code: 0 (ok)`, which means the full chain (your certificate plus
   the intermediate the server sends) leads to a root the client trusts, **and** (because of
   `-verify_hostname`, OpenSSL 1.1.0 or later) that the certificate is for `portal.example.ca`; without
   that option a valid certificate for some other name also prints `0 (ok)`. The second shows the name,
   the issuer and the `notAfter` expiry date. The third fails when fewer than 14 days remain; run it
   from a scheduled monitor and alert on it. On the server, `sudo certbot certificates` lists every
   certificate and its expiry.

**What breaks if the certificate expires or is wrong.** Browsers show a full-page warning on the
sign-in pages, and patients cannot reasonably continue. myCarlos treats the portal as unreachable:
linking a device and checking documents fail with "The portal request could not be completed. Check
your connection and device clock, then try again." (the message does not say the certificate is the
cause, so an expiry looks like an outage to the patient). The server-to-server calls from CARLOS also
stop. Treat an expired certificate as an incident, and check the date before blaming the network.
The same stop happens, with a valid certificate, when the certificate's **key** changes and CARLOS's
pin was not updated first (see the pin notice at the top of this section): CARLOS refuses the
connection before sending anything, so from the portal's side it looks like CARLOS went quiet.

**Alternatives.** If the clinic's hosting already provides it, a managed certificate works equally
well: a cloud load balancer's managed certificate (for example from the provider's certificate
service) or Cloudflare. Only the source of the certificate changes. Keep an edge that applies the
rules in the supplied `nginx.conf` (the access-log format that keeps request targets out of the log,
the limits on the CARLOS source addresses, the TLS floor) and keep the trusted-proxy settings above
consistent with the real proxy address. A CDN or load balancer that terminates TLS sees patient
traffic in clear text, so record that third party in the per-clinic evidence in
[`REAL_DATA_READINESS.md`](REAL_DATA_READINESS.md) before introducing patient information.

**Development only.** myCarlos debug Android builds trust, besides the phone's system authorities, one
bundled FAKE test root, through the debug-only `debug-overrides` of Android's network security
configuration (a resource that exists only in the debug source set), so that they can talk to a local
test portal. That root, and any certificate made from it, is for development and tests only. Never
install it on a production host, never use a certificate it issued in production, and never ask
patients to trust it; a release build of myCarlos does not contain or trust it, and trusts only the
phone's system authorities.

## Prepare one clinic

Copy the five examples and restrict access before adding credentials:

```bash
install -m 0600 deploy/production.env.example deploy/production.env
install -m 0600 deploy/outbox.env.example deploy/outbox.env
install -m 0600 deploy/migration.env.example deploy/migration.env
install -m 0600 deploy/database-admin.env.example deploy/database-admin.env
install -m 0600 deploy/maintenance.env.example deploy/maintenance.env
```

Replace every `replace-*` value. Use separate random values for every application secret. Keep the
database passwords URL-encoded and mount the database provider's CA certificate using
`PORTAL_DB_CA_FILE`. The outbox file deliberately repeats only the runtime database, reset-token,
session, outbox-encryption, retry, and SMTP settings the worker needs. Make worker-owned policy
changes in `outbox.env`; the similarly named values in `production.env` configure only the web and
general maintenance processes. The deployment refuses to start when the two files disagree on the
clinic, public URL, reset-token policy/key, or outbox encryption keys, or when the outbox database
connection resolves to a different target or runtime role. Shared clinic and service names are
also compared, along with the SMTP destination, sender, transport, and credentials, so messages
cannot silently use different branding or leave through an unintended relay. The
deployment loads the owner and admin files only into their one-shot jobs, and loads the
audit-deletion credential only for `prune-audit`; web, worker, and general operator commands never
receive those elevated credentials.

If you run a modified portal, also set `PATIENT_PORTAL_SOURCE_CODE_URL` in `production.env` to the
location of your modified source. Every page footer links there as "Source code", which is how the
portal meets section 13 of the AGPL; the default points at the upstream repository and is correct
only for an unmodified portal.

Use a capacity-appropriate value for `PORTAL_WEB_WORKERS`. Each worker can open
`PATIENT_PORTAL_DATABASE_POOL_SIZE + PATIENT_PORTAL_DATABASE_MAX_OVERFLOW` connections and the
default Argon2 concurrency reserves roughly 256 MiB at peak. Benchmark the target host before
changing either value:

```bash
docker compose -f compose.production.yaml run --rm web \
  carlos-patient-portal-maintenance benchmark-password-hashing
```

## Release and deploy

Tags matching `v*` publish an image with SBOM and build-provenance attestations to GitHub Container
Registry. Record the digest emitted by the release workflow; use that digest rather than its tag:

```bash
export PORTAL_IMAGE='ghcr.io/carlos-emr/carlos-portal@sha256:replace-with-release-digest'
export PORTAL_DB_CA_FILE='/etc/carlos-portal/postgresql-ca.pem'
scripts/production-deploy validate
scripts/production-deploy deploy
scripts/production-deploy status
```

Before `deploy`, take or verify a recoverable database snapshot. Each migration must remain
compatible with both the currently running image and the rollback image; use a reviewed maintenance
window for a breaking migration. The command runs Alembic with the schema-owner URL, reapplies the
append-only audit policy through the database-admin URL, and runs a
fail-closed preflight through the restricted runtime role. Preflight requires production policy,
PostgreSQL, a current schema, database TLS, a runtime role without inherited privileges or owned
non-system-schema objects, and exact relation, column, sequence, function, grant-option, and
`PUBLIC` ACLs across every user schema. ACLs or object ownership granting user-schema access to
roles outside the declared database admin, schema owner, runtime, and maintenance set are rejected.
Runtime and maintenance roles cannot access non-`public` schemas or create temporary objects. Runtime
connections, migrations, and audit retention each retain an explicit database `CONNECT` grant, and
runtime connections pin `search_path` to
`pg_catalog,public`, so a role-named schema cannot shadow portal objects. Migrations pin it to
`public`; PostgreSQL still searches the implicitly trusted `pg_catalog` first while using `public`
as the creation target. Only after those checks pass does it start web and outbox, then wait for
both containers to become healthy. It does not configure
DNS, edge TLS, managed backups, or monitoring on the host.

Before a migration, the wrapper proves that the schema-owner and direct database-admin credentials
target the same PostgreSQL system identifier, database OID, and database name over TLS. It then
reconciles database policy before querying the runtime, outbox, and maintenance credentials; this
ordering lets the policy job restore an explicitly declared `CONNECT` grant without weakening the
identity check on any credential. Audit pruning still verifies every credential before deletion.
The wrapper requires the migration, runtime, and maintenance sessions to use the roles declared by
database policy, and requires a direct database-admin session. Production URLs
cannot use libpq query parameters such as `host`, `dbname`, or `service` to override their declared
target or `options` to replace the enforced search path and bounded waits. Before any migration,
policy application, or audit prune, the wrapper compares both the host policy SQL and
database-identity query checksums with the copies packaged in `PORTAL_IMAGE`; run the wrapper from
the same reviewed release checkout as the image.

Migration connections fail after 10 seconds, lock waits after 10 seconds, and statements after 15
minutes. Database-policy connections use the same connect and lock limits and a 60-second statement
limit. Override these only for a reviewed migration using
`PORTAL_MIGRATION_CONNECT_TIMEOUT_SECONDS`, `PORTAL_MIGRATION_LOCK_TIMEOUT_MS`,
`PORTAL_MIGRATION_STATEMENT_TIMEOUT_MS`, or the corresponding `PORTAL_DATABASE_POLICY_*` variable.

The deployment command rejects any bind address except `127.0.0.1`, because the web process trusts
forwarding headers from its private bridge. Expose it through the reference nginx policy so
route-specific shared rate limits and CARLOS/internal endpoint ACLs remain in force. Do not publish
port 8090 on a public interface.

## Roll back the application

Keep the prior image digest with the deployment record. If the prior application version is
compatible with the current database schema, restart the processes without changing the schema:

```bash
export PORTAL_IMAGE='ghcr.io/carlos-emr/carlos-portal@sha256:current-digest'
export PORTAL_ROLLBACK_IMAGE='ghcr.io/carlos-emr/carlos-portal@sha256:previous-digest'
export PORTAL_DB_CA_FILE='/etc/carlos-portal/postgresql-ca.pem'
scripts/production-deploy rollback
```

Database downgrades are deliberately never automatic. Several migrations refuse to discard queued
messages or audit evidence. If an application rollback is not schema-compatible, enter maintenance
mode and follow a reviewed data migration and Alembic downgrade plan from a restored copy first.
The wrapper probes the rollback image for worker-specific settings support. When crossing back to
an older image that predates the isolated outbox environment and assertion keyrings, first export
`PORTAL_LEGACY_STAFF_ASSERTION_PUBLIC_KEY` with the unpadded base64url public key that image should
trust. Coordinate CARLOS to issue that image's legacy assertion shape during the rollback. The
wrapper warns, maps the public key to the older singular setting, and temporarily supplies the
legacy web environment to that worker. Later images retain the separate outbox secret file, and
rollback refuses to restart them unless the web and worker connections resolve to the same live
database and runtime role with TLS and bounded session waits. Unset the compatibility variable
before a later current-image deployment; current production releases deliberately reject singular
and keyring assertion settings used together.

## Operational commands

```bash
scripts/production-deploy readiness
scripts/production-deploy preflight
scripts/production-deploy outbox-status
scripts/production-deploy export-audit 0 1000 > audit-batch.jsonl
scripts/production-deploy cleanup-auth 30
scripts/production-deploy prune-audit
docker compose -f compose.production.yaml logs --tail 100 web outbox
```

Advance the audit export checkpoint only after `audit-batch.jsonl` is durably accepted by the
clinic's protected append-only sink. Schedule these commands with the host's audited scheduler and
capture their exit status. Run `cleanup-auth` at least daily: besides expired sign-in material, it
is what deletes offered appointment times once they start or their prompt expires, and a booked
time a day after the appointment (see the amendment in
`docs/architecture/patient-portal-runtime.md`), so a missed schedule keeps appointment data longer
than documented. Alert separately on container restarts, readiness failures, terminal
outbox rows, queue age, database saturation, and certificate expiry. Run retention pruning only
under the clinic's approved retention policy.
