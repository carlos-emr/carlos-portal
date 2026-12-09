# Sending to myCarlos

- **Covers:** what the portal keeps for Send to myCarlos, its switches, and the device, mailbox and
  linking routes.
- **For:** operators and CARLOS integrators.
- **Source of truth:** `carlos_patient_portal/mailbox.py`, `mycarlos_links.py`,
  `mycarlos_devices.py` and `config.py`; the format is the
  [delivery contract](architecture/mycarlos-delivery.md).
- **Last verified:** against main `062a65d93c3`, 8 Dec 2026.

## Send to myCarlos (being built)

Send to myCarlos lets a clinic send a document straight to the patient's myCarlos app. CARLOS seals
it to one of the patient's devices, and the portal holds only the sealed copy until the app picks it
up (plan: carlos-portal#41; format: `docs/architecture/mycarlos-delivery.md`). The portal keeps:

- each patient's opaque recipient ID (random, never derived from the health card number);
- linked devices and their public keys, one row per link;
- pending "Link myCarlos" codes, as keyed hashes only, and the wrong codes for the limits;
- the CARLOS clinic public keys handed to myCarlos when it links.

The audit trail has five event types for it: `mycarlos.link_code_create`, `mycarlos.link` (every
device link attempt, with its answer as the reason; refusals have outcome `failure`),
`mycarlos.device_list`, `mycarlos.device_remove` and `mycarlos.clinic_keys_publish`.

Requests from a linked device carry `X-MyCarlos-Device-Assertion`: a compact Ed25519 object
signed with that link's device key and bound to the exact request, the same framing as CARLOS's
staff and job assertions. `carlos_patient_portal/device_identity.py` checks it in the spec's order
(and the link request, signed with the new device's key), and its nonce goes into the store
staff and job assertions use. `tests/test_device_identity.py` runs every shared vector through
those checks.

`POST /api/mycarlos/link` links a device with a one-time code. The patient makes the code in the
portal at `/portal/mycarlos`, and the device sends it, with its two new public keys
and name, signed with the new key:

- **The code:** a public 8-character `link_id` and a secret 10-character code (Crockford base32),
  bound to the account and the signed-in session that made it, for 10 minutes and one use. Only an
  HMAC-SHA256 of the code is stored, under its own key derived from
  `PATIENT_PORTAL_SESSION_SECRET`; rotating that secret makes pending codes stop matching (they
  expire within 10 minutes anyway, and the sessions that made them are signed out).
- **Limits:** 5 wrong codes end a link; an account has at most 3 pending links (a fourth replaces
  the oldest); 10 wrong codes within 24 hours pause linking until 24 hours after the last one. A
  wrong code for a link that has ended counts nothing.
- **Answers:** a failed assertion is the generic 404; a wrong, expired, used or paused code is 403
  `{"code": "link_code_invalid"}`, the same for every reason; a key already linked is 409
  `device_exists`; and while CARLOS has published no active clinic key, every link is 409
  `clinic_keys_missing`, checked before the code, so the code stays pending and nothing is counted
  (a first link has no earlier pins, so its trust starts with the key list it links with; see
  [the link lifecycle](architecture/mycarlos-delivery.md#link-lifecycle-v1-additive)). On success: the recipient ID (made on the first link), the device key ID, the
  clinic's ID and name, and its key list (`kid`, SubjectPublicKeyInfo, status).
- **Per caller:** the route has the login limiter's budget in its own bucket, and the reference
  nginx policy adds its own zone and a 4 KiB body limit (`/api/mycarlos/link` and its
  `/patient/...` twin). Under a path prefix, the device signs the public path; the portal adds its
  root path back before it checks the signature.

`PATIENT_PORTAL_MYCARLOS_DELIVERY_ENABLED` (default `false`) turns the feature on. Leave it off:
it is still being built, and while it is off none of its pages or routes exist.

More switches, also default `false`, turn on later parts:

- `PATIENT_PORTAL_MYCARLOS_MAILBOX_ENABLED`: the device mailbox (pickup of sealed copies).
- `PATIENT_PORTAL_MYCARLOS_APPROVAL_ENABLED`: device approval (a clinic or an existing device
  approving a new one). It needs delivery and the mailbox on, and a valid
  `PATIENT_PORTAL_PUBLIC_BASE_URL`; otherwise the portal refuses to start.
- `PATIENT_PORTAL_MYCARLOS_APPROVAL_CONTRACT_V2_ENABLED` (off by default): device approval
  contract v2, where a request staff approve may wait 24 hours (myCarlos #144). Off, the portal
  lists and takes only v1. Turn it on only after this clinic's CARLOS takes v2.
- `PATIENT_PORTAL_MYCARLOS_AVAILABILITY_ENABLED`: "documents ready" availability for linked
  devices, both the push enrollment and the waiting check a locked myCarlos asks with its waiting
  key (see *The waiting check* in `docs/architecture/mycarlos-delivery.md`). It needs delivery on.

The tables behind both exist from migration 0018 whatever the switches say (see *Rolling out
0018* under Migrations).

The patient browser controls use the same off switch:

- `GET /portal/mycarlos` shows instructions without creating a code. `POST /portal/mycarlos/code`
  requires CSRF and the current account's live session with proof of actual SMS MFA. Development
  email MFA is accepted only in development; its proof is refused outside that mode. A
  password-only session can complete the existing MFA flow through `POST /portal/mycarlos/mfa`.
- A separate HKDF-derived key authenticates the HttpOnly, SameSite-Strict MFA proof cookie, bound
  to the exact session token and factor. It is Secure outside development, respects the deployment
  path prefix, and is cleared on logout or session replacement. It never authenticates device API
  calls. No new browser cookie is issued while the feature is off.
- Codes appear once in the no-store POST response, never in URLs or plaintext database fields.
  Creating another retains the existing three-pending-code rule; it does not promise to revoke all
  preceding codes immediately.
- Account → Linked devices lists the account's active devices. Removal has a read-only confirmation
  and a CSRF-protected POST, is account-scoped and idempotent, and preserves the device audit row.
  Waiting-copy deletion belongs to the mailbox step; this browser checkpoint does not add it.

The QR/lifecycle follow-up renders the frozen link-v1 payload locally as a regular PNG QR code
with explicit UTF-8 ECI. Only the no-store code-creation response permits its local image data
URI; the typed code remains available. Generating a PNG is not proof that the native scanner
can decode it: exact ASCII, accented, CJK and decomposed-Unicode round trips remain required.
The reviewed Segno dependency is pinned and hash-locked; it requires no external QR service.
Key refresh and pending-only response recovery follow the additive
[link lifecycle v1 contract](architecture/mycarlos-delivery.md#link-lifecycle-v1-additive).
Other EMRs can implement a configured producer adapter under the
[interoperability requirements](architecture/producer-interoperability.md); a generic
EMR adapter is not already implemented by this change.

This remains a partial M2 checkpoint. Actual native QR decoding/scanning and content-free device
notices remain completion gates. The QR producer adds Segno; this follow-up adds no database
migration, document verification result or mailbox.

The internal routes CARLOS calls (registered only while the switch is on):

- `PUT /internal/carlos/mycarlos/clinic-keys`, by the `key-publish` job only. The body is the
  clinic's whole key list, `{"keys": [{"kid", "spki", "status", "replaces_kid",
  "replacement_signature"}]}`, 1 to 16 keys. `spki` is a P-256 SubjectPublicKeyInfo (DER, unpadded
  base64url), `kid` must be b64url(SHA-256(spki)), and `status` is `active` or `revoked`. The same
  list again changes nothing. A published key can never disappear (`409 key_missing`: list it as
  revoked), a revoked key can never return (`409 key_revoked`), and a stored key's replacement
  details can never change (`409 key_changed`). The keys are what a device receives when it links.
- `GET /internal/carlos/patients/{demographic_no}/mycarlos/devices`, staff with
  `portal.mycarlos.device.manage`. It returns the patient's `recipient_id` (null before the first
  link) and every device, removed ones too, with its key ID, name, status, times, and the X25519
  and Ed25519 public keys CARLOS seals to and checks receipts with.
- `POST /internal/carlos/patients/{demographic_no}/mycarlos/devices/{device_key_id}/remove`, the
  same permission. It removes one device for good. Removing it again changes nothing, and a device
  of another patient is `404`. Each call is audited (`mycarlos.device_list`,
  `mycarlos.device_remove`, `mycarlos.clinic_keys_publish`).
