# Security and privacy

Moved from the README unchanged; see [the documentation index](index.md).

## Unlock Secret Storage

`carlos_patient_portal.unlock_secrets` owns generated passphrase storage for encrypted CARLOS
emails.
It provides service functions to generate, create, list, read/decrypt, and revoke secrets. Stored
passphrases use AES-256-GCM with a key derived from
`PATIENT_PORTAL_UNLOCK_SECRET_ENCRYPTION_SECRET`; audit events record create/read/revoke without
storing the raw passphrase.

For production integration, `/internal/carlos/patients/{demographic_no}/unlock-secrets` generates a
clinic-scoped, permission-checked, idempotent password in `pending` state using `source_reference`.
After CARLOS successfully encrypts and sends the message it calls
`/internal/carlos/unlock-secrets/{id}/publish`; send failure calls
`/internal/carlos/unlock-secrets/{id}/revoke`. Patient and FHIR surfaces expose only published
records. The caller supplies a service Bearer token plus
authenticated CARLOS provider ID, display name, clinic ID, and permission headers. Stable provider
IDs and target secret IDs are retained in the audit trail.

The normal internal API never accepts caller-supplied plaintext. Generated values use the PR #3135
format `word-word-###-word-word-###`, selecting four words
uniformly from the reviewed 4096-word list and six independent decimal digits. This provides about
68 bits of entropy while remaining copyable and readable to patients.

The service functions require clinic scope and either account or demographic scope for reads and
revokes. Patient-facing routes should pass the authenticated account id; staff/CARLOS-side routes
can use the clinic id plus `demographic_no`.
