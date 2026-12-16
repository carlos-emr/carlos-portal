# Operations

- **Covers:** running a deployed portal: its processes and schedules, health checks, key rotation, backups, maintenance mode, audit retention.
- **For:** clinic operators running a portal, and reviewers.
- **Source of truth:** `carlos_patient_portal/cli.py` (the commands), `carlos_patient_portal/routes/public.py` (health, readiness, metrics), `carlos_patient_portal/config.py` (settings and keyrings), `carlos_patient_portal/web_support.py` (maintenance mode), `scripts/production-deploy`.
- **Last verified:** against main `062a65d93c3`, 8 Dec 2026.

How a running portal is operated, in short, followed by
[audit retention, backups and secret rotation](#audit-retention-backups-and-secret-rotation), which
was moved from the README unchanged. Installing and releasing are in
[the production deployment guide](../deploy/README.md); the record to complete before real patient
data is [the real-data readiness record](../deploy/REAL_DATA_READINESS.md); the Apple push key has
[its own guide](apns-key-operations.md). Terms are defined in the [glossary](glossary.md); the rest
of the documentation is listed in [the documentation index](index.md).

## Operating the portal in short

### Portal processes and when each runs

One image runs every portal process:

| process | runs | what it does |
|---|---|---|
| web (FastAPI) | always | Patient pages, APIs, FHIR and CARLOS's internal routes. With myCarlos delivery and mailbox on, it also runs the mailbox worker and the availability-notice dispatch inside the same process. |
| `carlos-patient-portal-outbox-worker` | always, beside the web process | Sends queued email with retry-safe leases. It gets its own environment file, without the web process's identity, audit, internal-API, SMS or unlock-secret credentials. `--once` drains and exits. |
| `carlos-patient-portal-migrate` | once per release | Alembic migrations, as the schema-owner role. |
| `carlos-patient-portal-maintenance` | on a schedule | `cleanup-transient-auth` (at least daily; it also ends myCarlos sends past their own time, `mycarlos_sends_expired=` and `mycarlos_sends_emptied=`), `export-audit` (to the clinic's append-only sink), `prune-audit` (only under the clinic's retention policy, as the separate maintenance role), `rotate-unlock-secrets` (during a key rotation), `outbox-status` (queued deliveries by kind and status), `benchmark-password-hashing` (when sizing a host). `backup-sqlite` and `restore-sqlite` are for development only. |
| `carlos-patient-portal-preflight` | before real data, and on every deploy | Fail-closed checks of the live configuration and database: production policy, PostgreSQL over TLS, a current schema, and exact roles and grants. One JSON verdict and an exit code. |
| `carlos-patient-portal-deployment-probe` | by the deploy wrapper | Secret-free checksums and database identities, so the wrapper can prove every credential points at the same database before it changes anything. |

`scripts/production-deploy` checks the probes, then runs migrate, the grants and
[preflight](glossary.md#preflight), and only then starts the web process and the
[outbox worker](glossary.md#outbox-worker). Schedule the maintenance commands with the host's
audited scheduler and alert on their exit status. A missed `cleanup-transient-auth` keeps sign-in
material and offered times longer than documented. When myCarlos pickup is switched off,
the same command also expires previously accepted sealed copies for this clinic. Each run
checks up to 100 due copies (or the smaller `--batch-size`), using their original expiry.
This bound also applies to residual copies on a removed device. When expiring a residual copy,
cleanup also records the device removal if its notification is still outstanding. The
copy count excludes that notification. Device unlink and the enabled mailbox worker
retain their separate removal reconciliation.
Dry-run reports `mailbox_due`; a write reports `mailbox_expired`. Run another batch if the
first fills. Physical deletion depends on the maintenance schedule and backlog.

The mailbox worker clears expired device approval codes for its clinic on its one-minute sweep,
up to 100 attempts per sweep. Scheduled `cleanup-transient-auth` also clears these values, even
when approval or mailbox routes are disabled. The `approval_codes` count covers up to
`--batch-size` attempts per run. Dry runs count eligible attempts. Each attempt keeps its sequence
and submission time after its code is cleared.

### Health, readiness and metrics

- `GET /health` is open and only says the process answers.
- `GET /internal/health/db`, `GET /internal/readiness` and `GET /internal/metrics` need
  `Authorization: Bearer <PATIENT_PORTAL_INTERNAL_HEALTH_TOKEN>`; a wrong or missing health token
  gets the same 404 as an unknown path. The health token must be set outside development.
- [Readiness](glossary.md#readiness) answers 503 when the database is unreachable, when the schema is not at the packaged
  head, and in maintenance mode. Its body also carries the sign-up requests waiting for CARLOS
  and, with the myCarlos mailbox on, the mailbox counts (copies waiting for patients, events
  waiting for CARLOS) that the sending alerts read. Counts only, never patient data.
- Metrics are each worker's in-memory request and failure counts and durations.

### Rotating keys and tokens

Each portal secret rotates differently. The details are in
[audit retention, backups and secret rotation](#audit-retention-backups-and-secret-rotation) and in
[configuration](configuration.md); a [keyring](glossary.md#keyring) is what lets a key change
without breaking what the old key protects.

- **Outbox keyring** (`PATIENT_PORTAL_OUTBOX_ENCRYPTION_KEYRING`, `_ACTIVE_KEY_ID`): add the new
  key, keep the old one until no queued row, prepared invite or sign-up request still uses it, and
  restart web and outbox with the same keyring. Replacing the single
  `PATIENT_PORTAL_OUTBOX_ENCRYPTION_SECRET` instead leaves every message already queued
  unreadable.
- **Unlock secrets** (`PATIENT_PORTAL_UNLOCK_SECRET_ENCRYPTION_KEYRING`, `_ACTIVE_KEY_ID`): add the
  new key, run `rotate-unlock-secrets` until it reports zero, check reads and a backup, then retire
  the old key. Removing a key that records still use makes those unlock secrets unreadable.
- **CARLOS staff and job assertion keys** (`PATIENT_PORTAL_INTERNAL_STAFF_ASSERTION_PUBLIC_KEYRING`,
  `PATIENT_PORTAL_INTERNAL_JOB_ASSERTION_PUBLIC_KEYRING`): add the new `kid`, move CARLOS to it,
  then remove the old `kid` once nothing signed with it is still live. Swapping in place refuses
  every call until CARLOS has the new key. For a leaked key, remove it at once and accept that
  pause. Never reuse a `kid`.
- **The [service token](glossary.md#service-token), `PATIENT_PORTAL_INTERNAL_API_TOKEN`**: set the new value with the old one in `_PREVIOUS`, cut
  CARLOS over, then clear `_PREVIOUS`. Left set, both tokens keep working.
- **Session, identity-proof and audit-hash secrets** have no keyring. Rotating the session secret
  signs every patient out and voids pending codes and links. Rotating the identity-proof secret voids
  pending invitations. Rotating the audit-hash secret breaks correlation of earlier audit rows and
  restarts the sign-up counts.

### Backups

The portal's PostgreSQL database is backed up by the platform: managed snapshots, point-in-time recovery, or
`pg_dump`/`pg_restore`. Before a pilot, run and record a restore drill, and record that the data
volume, snapshots, backups and their transport are encrypted. Take or check a snapshot before every
deploy; database downgrades are never automatic.

### Maintenance mode

In [maintenance mode](glossary.md#maintenance-mode) (`PATIENT_PORTAL_MAINTENANCE_MODE=true`),
every request gets 503 with
`Retry-After` (`PATIENT_PORTAL_MAINTENANCE_RETRY_AFTER_SECONDS`): a notice page for a browser, a
FHIR `OperationOutcome` for FHIR, JSON otherwise. CARLOS's internal calls get 503 as well. Still
answering:
- `/health`, and the token-protected database health, readiness (which itself answers 503,
  `"status": "maintenance"`) and metrics;
- the notice page's own stylesheet, script and logo;
- language selection (`GET /locale/...`).

## Audit retention, backups and secret rotation

Run audit retention pruning from an installed wheel:

```bash
carlos-patient-portal-maintenance prune-audit --dry-run
carlos-patient-portal-maintenance prune-audit --batch-size 1000
carlos-patient-portal-maintenance cleanup-transient-auth --dry-run
carlos-patient-portal-maintenance cleanup-transient-auth --retention-days 30
carlos-patient-portal-maintenance export-audit --after-id 0 --batch-size 1000
```

Apply [`deploy/postgresql-audit-roles.sql`](../carlos_patient_portal/deploy/postgresql-audit-roles.sql)
after migrations. The web/outbox runtime role can select and append audit events but cannot update,
delete, or truncate them. Configure `PATIENT_PORTAL_MAINTENANCE_DATABASE_URL` with the separate
audit-maintenance role only in the offline prune job; destructive pruning refuses the runtime URL.
For PostgreSQL, the pruning command compares the live runtime and maintenance database identities
after connection parameters are resolved, and production pruning requires TLS on both sessions.
Checkpoint each successful JSONL export by its final `id` and ship it to an access-controlled,
append-only centralized sink before advancing the checkpoint.

The built-in backup/restore helper is intentionally limited to file-backed SQLite databases for
local development and small pilot recovery drills:

```bash
carlos-patient-portal-maintenance backup-sqlite --output /secure/backups/portal.db
carlos-patient-portal-maintenance restore-sqlite --input /secure/backups/portal.db --overwrite
```

SQLite backup and restore are development-only. Stop every portal process and SQLite client before
restore. The restore command rejects an existing
destination `-wal` or `-shm` sidecar rather than risking a false-success restore over live WAL state;
checkpoint and close the database cleanly, verify the sidecars are gone, run restore, then restart
the application and readiness checks.

PostgreSQL deployments should use managed database snapshots, PITR, or `pg_dump`/`pg_restore` from
the deployment platform. Before a pilot, run and document at least one restore drill against a
non-production database.

Before pilot traffic, record evidence that the PostgreSQL data volume, every snapshot, every
backup/export, and backup transport are encrypted. Keep storage-encryption keys outside the
database account and restrict snapshot/restore permissions separately from the portal runtime
role. The application encrypts reset payloads and unlock secrets itself, but patient email, phone,
demographic number, and audit metadata intentionally remain queryable database columns and depend
on this infrastructure control.

Keep `PATIENT_PORTAL_SESSION_SECRET`, `PATIENT_PORTAL_IDENTITY_PROOF_SECRET`,
`PATIENT_PORTAL_AUDIT_HASH_SECRET`, outbox encryption keys, and unlock-secret encryption keys as
separate random values in the deployment secret manager. For unlock-secret rotation, configure
`PATIENT_PORTAL_UNLOCK_SECRET_ENCRYPTION_KEYRING` as a JSON object containing the old and new keys,
set `PATIENT_PORTAL_UNLOCK_SECRET_ACTIVE_KEY_ID` to the new key, and run:

```bash
carlos-patient-portal-maintenance rotate-unlock-secrets --batch-size 100
```

Repeat until the command reports zero, verify reads and a backup, then retire the old key. New writes
always use the active key; reads select the retained key by each record's `encryption_key_id`.
The rotation command also upgrades legacy unlock-secret ciphertext to the record-bound v2
encryption context.

The remaining secrets have deliberately different rotation behavior:

- Rotating `PATIENT_PORTAL_SESSION_SECRET` invalidates all sessions, MFA challenges, reset tokens,
  and CSRF tokens. Schedule it as a patient sign-out event. The portal does not use this value as a
  key directly: `token_keys.py` derives five independent HKDF keys from it, one each for CSRF
  signatures, session tokens, MFA challenge/code hashes, password-reset tokens, and email-change
  tokens, so a value minted for one purpose cannot be valid in another. All five rotate together
  with the secret. The email-change key also protects phone-ownership proof codes, so rotating
  this secret additionally invalidates any contact change waiting on its confirmation — plan for
  patients having to restart those.
- Rotating `PATIENT_PORTAL_IDENTITY_PROOF_SECRET` invalidates pending invitations; reissue them
  after cutover.
- Rotating `PATIENT_PORTAL_AUDIT_HASH_SECRET` changes pseudonymous client/invite correlations;
  record the cutover time for investigations. It also restarts the self sign-up rate-limit counts,
  which are keyed by those hashes.
- Rotating `PATIENT_PORTAL_INTERNAL_API_TOKEN` does not require a synchronised restart. Set
  `PATIENT_PORTAL_INTERNAL_API_TOKEN` to the new value and
  `PATIENT_PORTAL_INTERNAL_API_TOKEN_PREVIOUS` to the outgoing one, restart the portal, cut CARLOS
  over to the new token, then clear `_PREVIOUS` and restart the portal again. Both values are
  accepted while `_PREVIOUS` is set, so leaving it configured permanently defeats the rotation;
  treat clearing it as part of the same change.
- Rotate CARLOS assertion keys by adding the new public key under a new `kid` in
  `PATIENT_PORTAL_INTERNAL_STAFF_ASSERTION_PUBLIC_KEYRING`, restarting the portal, moving the
  caller to that `kid`, then removing the old member after every assertion issued under it has
  expired. Never reuse a `kid` for different key material. The portal accepts both keys during the
  overlap and selects exactly the key named by the signed assertion.
