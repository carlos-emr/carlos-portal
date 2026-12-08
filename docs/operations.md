# Pilot operations

Moved from the README unchanged; see [the documentation index](index.md).

## Pilot Operations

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
