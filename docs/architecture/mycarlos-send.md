# Send to the clinic from myCarlos: message format and contract (`mycarlos-send/1`)

**Status:** contract approved by Ben on 14 Dec 2026 ("Contract looks good"), so `mycarlos-send/1` is
frozen (decision 1). The next step is the rollout plan ("Rollout" below). Nothing is built yet. Every
part would ship behind off-by-default switches.
**Applies to:** carlos-portal (a blind store-and-forward mailbox), CARLOS (the receiving adapter),
myCarlos (the sender).
**Tracking:** [mycarlos#282](https://github.com/carlos-emr/mycarlos/issues/282). Related: the
clinic-to-patient contract in [mycarlos-delivery.md](mycarlos-delivery.md) (this document mirrors it
and reuses its keys, framing and device assertions), [link lifecycle
v1](mycarlos-link-lifecycle-v1.md), and the job-principal pattern of the sign-up claim and result
routes.
**Shared vectors:** [`tests/fixtures/send-contract-v1.json`](../../tests/fixtures/send-contract-v1.json),
made by [`tests/send_contract_reference.py`](../../tests/send_contract_reference.py) (FAKE data, no
keys, no randomness).
**Written:** 2026-11-23, revised the same day after the design review (nine must-fixes). **Revised
2026-11-30: the request-only window** (Ben: "yes, update 103 with the request-only window"): a patient
sends **only in answer to an upload request the clinic made** (see "Upload requests: the clinic asks
first"); it added the questions Q13 and Q14 and kept Q5 (the scanner) open, all three since
decided. **Revised 2026-12-04: Ben's decisions** on Q5, Q13 and Q14, and the small
defaults (Q15). Sending is **two independent clinic switches** (portal modules): answering the clinic's
upload requests (default on) and sending at any time (default off), replacing `unsolicited_send`. **Virus
scanning is required**: nothing reaches the clinic's inbox or queue until the scanner passes it, and
while the scanner is down messages wait. A request's answer lands in the **requesting provider's inbox**,
an any-time message in the **shared clinic queue**. The patient may **decline** a request, and a request is
never extended. **Revised 2026-12-10: Ben's answers to the twelve open points** (9 and 10 Dec; table
"Ben's decisions of 9 and 10 December" below): `/1` is frozen at approval; a typed message may always go
with an answer; sizes stay visible in v1; CARLOS re-asks by itself after a refusal that is not the
patient's fault; ClamAV runs on the CARLOS host; a per-patient any-time switch and a daily cap; the right
to ask is grantable to any role (doctors and nurses by default) with a cap of three open requests per
patient; answers waiting in a provider's inbox reach the owner group; scanner outages alert; the standing
notice's wording; the gateway preset; and portal tombstones kept as long as its audit rows.
**Design background:** carlos-emr/mycarlos#282 (send to the clinic) and the maintainers' design notes
on patient-to-clinic sending (what exists today, and the sketch of the request window).

This document is the single source for the format: CARLOS and myCarlos are to link here and carry a
byte-identical copy of the fixture. **Ben approved it on 14 Dec 2026**, so `mycarlos-send/1` is
**frozen** (decision 1 below): from now on a change to any signed or sealed object is a
`mycarlos-send/2`, served beside `/1`.

## Ben's decisions of 9 and 10 December

| # | Point | Decided |
|---|---|---|
| 1 | When the format becomes final | **Frozen at approval** (9 Dec). There is no pilot version name; a later fix to a signed object is `/2` plus support for both ("Versioning") |
| 2 | Text with an answer | **A typed message may always go with an answer's documents** (9 Dec), up to the 8,192-byte text ceiling; there is no field in the request that allows or forbids it. The message travels **only inside the sealed send**: never by SMS, email or push, which carry no words of it ("What it does") |
| 3 | File sizes seen by the portal | **Visible in v1, said in the privacy notice** (9 Dec). Padding to size buckets is a possible next version: [carlos-portal#232](https://github.com/carlos-emr/carlos-portal/issues/232) ("The outer record") |
| 4 | A refusal that is not the patient's fault | **CARLOS re-asks by itself** (9 Dec): for `chain_mismatch`, `hash_mismatch` and `scan_unavailable` it makes a fresh request with the same words and limits and tells the provider. Damage on the way is re-asked until the original request's end; **a `scan_unavailable` refusal has its own deadline, 7 days after the refusal, and its re-request waits for the scanner** (14 Dec). The provider's own new request replaces a pending re-request; with the switch off, or once the deadline passes, the provider sees "Make a new request". No format change (point 8 of "Upload requests") |
| 5 | Where the scanner runs | **ClamAV on the CARLOS host** (9 Dec), over a local socket; **the clinic's IT keeps its signatures current** (not packaged). A stale scanner still says "clean", so the administrator screen shows the signature date; there is no refusal on age ("Virus scanning") |
| 6 | Stopping one patient's any-time messages | **A per-patient "may send at any time" switch in CARLOS, and a daily cap** on any-time messages (9 Dec; CARLOS only, no format change; "CARLOS: where it lands") |
| 7 | Who may ask, and how many open requests | **The right `_portal.upload_request` can be given to any role**, from a checklist of roles in CARLOS Administration, and is **given to doctors and nurses by default** (Ben: "Make it possible to give to any role, just like a checklist of roles or something but default to doctors and nurses"). **Up to 3 open requests per patient, at most one per requesting provider**; requests have no "kind" (10 Dec) |
| 8 | An answer to a provider who is away | **The owner group also sees answers left unreviewed in a provider's inbox after 3 working days** (10 Dec) |
| 9 | Who is told when the scanner is down | **An alert after 1 hour down, through CARLOS's existing administrator alert; a daily reminder while it lasts; a final warning 24 hours before the oldest waiting message would be refused** (10 Dec) |
| 10 | The standing notice | **"This is not for emergencies. If you need help now, call 911 or go to the nearest emergency department. The clinic may not read this for some days."** Ben chose this English text (10 Dec). It goes through the clinical-safety review in Q12 before translation |
| 11 | The gateway preset | **Answering requests on, sending at any time off** (10 Dec) |
| 12 | Retention of tombstones and of the patient's copy | **Portal tombstones are kept as long as the portal keeps its audit rows** (`audit_retention_days`, 9,150 days by default). **The app's sent record is hide-only**, as drafted (10 Dec) |

## Defaults (approved with the contract, 14 Dec 2026)

| # | Question | Default |
|---|---|---|
| Q1 | Which platforms send | **Desktop only in v1.** The Android portal client is switched off by design today; phone sending is a separate piece (an issue to enable and review the Android portal client, with its threat-model change) |
| Q2 | Who owns the shared clinic queue | CARLOS **refuses to enable** until an owner group is named. The group owns the shared clinic queue and sees answers unreviewed in a provider's inbox after three working days (decision 8). The app contains the fixed notice from decision 10. There is **no response-time promise** |
| Q3 | What the sent record keeps | A **descriptor only** (name, type, size, hash, provenance) for files that did not come from the vault; vault files are referenced by record id |
| Q4 | Video | **Phase 2**, with the caps in the phase table below; the protocol already carries it |
| Q5 | Scanning | **Decided (Ben, 4 Dec 2026): required.** There is no optional mode and no "not scanned" label: **nothing is released into CARLOS** (no inbox row, no queue item, no document, no Messenger message) until the scanner passes every file, and **while the scanner is down messages wait** (`scanner_unavailable`). ~~The clinic's adapter refuses to start without a configured scanner.~~ **Amended (Ben, 15 Dec 2026):** with no scanner configured the adapter still starts and collects; what it collects stays in quarantine as `scanner_unavailable` and is never filed unscanned. The scanner is a pluggable interface; its first backend is **ClamAV** (`clamd`). **Where it runs (decided, Ben, 9 Dec 2026): on the CARLOS host**, beside the adapter that opens the message (see "Virus scanning"); in a single-host install that is the portal's host as well. The clinic's IT keeps its signatures current. CARLOS has no scanner today, so the hook and its ClamAV backend are work still to do |
| Q6 | Portal storage | **Database blobs in v1** with a documented ceiling (phase 1 limits); video needs an object store |
| Q7 | Who can open it | A **new X25519 clinic inbox key** (authenticated by a signed statement, below); the portal never re-encrypts or reads |
| Q8 | Whose messages | **The link's own person only**; dependents and guardians are a separate verified-relationship project |
| Q9 | Recall | **Only before the clinic accepts it** into a chart; never after; by a device-signed request (below) |
| Q10 | Acknowledgement signing | CARLOS signs acknowledgements with an existing **clinic signing key (ES256)** so the app never shows "filed" on the portal's word |
| Q11 | Replies | **Not in v1.** `conversation_id` is carried and `in_reply_to` is reserved (must be null). The **upload request** (below) is the first clinic-to-patient message type, but it asks for documents; it is not a chat reply, and replies to a patient's message stay a later contract version |
| Q12 | Order of work | This contract first, reviewed (security **and** clinical-safety) before any code |
| Q13 | Who may start a send | **Decided (Ben, 4 Dec 2026): two independent clinic switches**, each a portal module (see "Two clinic switches"): **`patient_send_requested`**, "patients may answer the clinic's upload requests", **on by default**; and **`patient_send_any_time`**, "patients may send at any time", **off by default**. Either may be on without the other. Both sit under the deployment's ceiling `PATIENT_PORTAL_MYCARLOS_SEND_ENABLED`, which stays off until the whole flow works. **The gateway preset (decided, Ben, 10 Dec 2026):** requested on, any time off |
| Q14 | Where a message lands | **Decided (Ben, 4 Dec 2026): two landing paths.** An **answer to a request** goes straight to the **requesting provider's inbox**, as an unreviewed item "in answer to your request of ..."; if that provider is inactive or gone it goes to the shared clinic queue. An **any-time message** goes to the **shared clinic queue** (Q2), which staff file from. Nothing enters a chart except by an explicit staff action |
| Q15 | The request's small defaults | **Decided (Ben, 4 Dec 2026):** at most **3 files** by default (1 to 10 allowed); open for **7 days** by default, **30 at most**; the patient **may decline** a request; **no extensions**: a request's end is fixed when it is made, and if the clinic needs more time or more files, staff make a new request |

## What it does

**The clinic asks first.** A staff member in CARLOS creates an **upload request** for one patient:
what is needed and why, in plain words, who is asking, the most files and bytes, and when it ends.
The patient sees it in myCarlos. A request is **a window for exactly one send**: it closes when that
send is submitted, when the patient declines it, when it expires, or when the clinic withdraws it.
While the clinic's switch "patients may send at any time" is off (its default), there is **no way to
send anything the clinic did not ask for** (Q13).

A patient opens myCarlos on a desktop, chooses the request, attaches up to the allowed number of
documents from the vault or a file, may type a message to go with them (always allowed, decision 2),
reviews all of it, and presses Send. The typed message travels only inside the sealed send: no SMS,
email or push notification ever carries its words. myCarlos seals the message to the clinic's **inbox key** (after checking that key's
signed statement) and uploads it in independently checked chunks to the portal, which stores
ciphertext it cannot open. CARLOS polls the portal, claims a waiting message with a lease, opens it,
checks it **against the request it made**, has **every file scanned for viruses**, and only then files
it **for staff review**: in the requesting provider's inbox for an answer to a request, or in the shared
clinic queue for an any-time message, linked to the patient. CARLOS then returns a **signed
acknowledgement**. The portal
deletes what it held once the clinic has filed it, or after 7 days.

The patient is told exactly what happened, and **no state means a staff member has read or reviewed
anything**.

**Deployment off switches** (the ceiling; each stays off until the whole flow works end to end):
- **portal:** `PATIENT_PORTAL_MYCARLOS_SEND_ENABLED=false`. While off, no route below is registered:
  they answer 404, and `send-capabilities` answers 404 so the app says the clinic cannot receive.
- **CARLOS:** `patient_portal.mycarlos.send.enabled=false`; it also refuses to enable without an
  owner group (Q2). (Until 15 Dec 2026 it also refused without a configured virus scanner; Q5 as
  amended that day lets it collect and hold everything in quarantine until a scanner passes it.)
- **myCarlos:** the Send step appears only when the clinic's capabilities say it can receive, and then
  only as the two clinic switches below allow.

## Two clinic switches (Q13)

Under that ceiling, **the clinic** decides what patients may send, with two switches that are
**independent**: either may be on without the other. They are **modules** in the portal's per-clinic
module switches (the design of carlos-portal #96: the deployment ceiling AND the clinic's switch give the
effective state; CARLOS Administration changes the clinic's switch through the signed
`PUT /internal/carlos/clinic-modules`, behind its own permission; every change is audited).

| Module key | Plain words (CARLOS Administration) | Default | When on | When off |
|---|---|---|---|---|
| `patient_send_requested` | "Patients may answer the clinic's upload requests" | **on** | staff can make upload requests; a patient can send **once** against a live request of theirs, or decline it | staff cannot make a request (the portal answers `409 module_disabled` and CARLOS says so in a plain sentence); every send that names a request, and every decline, gets the one closed-window 404; open requests cannot be answered, but their rows are kept and expire on their own schedule ("off never deletes"), so turning the switch on again before they expire makes them answerable again |
| `patient_send_any_time` | "Patients may send at any time" | **off** | a patient may send a message **without a request** (`request_ref: null`); it lands in the **shared clinic queue** | a send without a request is refused, `422 request_required` |

- **"Default"** is the clinic's switch when the clinic has stored no value. Unlike the other modules of
  #96, whose switch with no stored value is on, **`patient_send_any_time` is off with no stored value**: a
  clinic turns it on only by choosing to.
- **The clinic enforces both too.** CARLOS keeps its own record of the two switches (it is the one that sets
  them) and refuses to file what they do not allow: a message without a request while its any-time switch is
  off is a signed `refused` with `request_required`; a request is only ever made while the requested switch
  is on. So a dishonest portal can skip its own check but cannot get an any-time message filed against the
  clinic's choice.
- **Turning a switch off stops uploads in progress too.** Every route of the module answers as if the
  window were closed, so a send that was still uploading gets the 404 at its next part or at `complete`, is
  cancelled like any lost window, and the app tells the patient it was not sent. Its request stays
  `reserved` until the idle reservation lapses (`reservation_idle_seconds`, one hour): if the switch comes
  back on sooner, the patient can neither decline nor send against that request until then. A send that had already
  completed (`received`) goes on to the clinic, which applies its own record of the switches when it files
  it: an answer to a request it issued is filed; an any-time message is filed only while CARLOS's any-time
  switch is on, and is otherwise a signed `refused` with `request_required`. The switches are read through the
  module cache, so a change takes effect within the cache's stated delay, not instantly.
- **Capabilities** tell the app both values (`requested_send`, `anytime_send`), so it offers Send against
  a request, at any time, both, or neither, and says why when it offers nothing.
- **The capabilities are not signed** (see "The inbox key is authenticated"), so a dishonest portal could
  report `anytime_send` true while the clinic's switch is off, and the app would offer a send the clinic
  does not accept. That gains the portal nothing: the message is sealed to the clinic's inbox key, and
  CARLOS, which keeps its own record of the switch, answers a signed `refused` / `request_required`, which
  the app shows. The worst is a refused message, never one read or filed. A request, by contrast, is
  clinic-signed, so the portal cannot invent one.
- **Gateway preset (decided, Ben, 10 Dec 2026):** requested **on**, any time **off**. Answering a request is
  part of the myCarlos exchange that gateway keeps; sending at any time is a clinic choice, never a preset.

## Keys

| Key | Held by | Used for |
|---|---|---|
| **Clinic inbox key**, X25519 (**new**) | CARLOS, in its keyring file, with rotation | Opening the message's content key. **Named to the app only by a signed statement** (next section) |
| Clinic signing key, ECDSA P-256 (existing) | CARLOS | Signing acknowledgements, the inbox key statement, **upload requests** and (unchanged) delivery manifests |
| Device signing key, Ed25519 (existing, per link) | myCarlos, in the vault | Device requests (the assertion), the signature on the envelope and on a recall request |
| Content key, 32 random bytes (**new**, per message) | myCarlos, **only in memory** while sending | Sealing the envelope and the chunks |
| Job key `upload-sync` (existing pattern, **its own keypair**) | CARLOS | The job assertion that collects submissions; one permission, `portal.upload_request.collect`. It cannot create or withdraw a request, and the `delivery-sync` key cannot collect |
| Staff assertion (existing pattern) | CARLOS, per staff member | Creating and withdrawing upload requests: permission `portal.upload_request.manage`, which only CARLOS's `_portal.upload_request` right can obtain |

The device encryption key (X25519) is **not** used for what the patient sends: that direction seals to the
clinic. It is used for one thing in the other direction: the **words of an upload request** are sealed to
it, so the portal never reads them.

## Upload requests: the clinic asks first

**Plain words.** Before a patient can send anything, the clinic must ask. A staff member opens the
patient's chart and chooses "Ask the patient to send something": what is needed, why, how many files at
most, and until when. CARLOS makes the request and hands the portal only an opaque reference and the
limits; the words go to the patient's device, sealed. The patient sees a card in myCarlos ("Dr. A asks
you to send ..."), picks the files, checks them and sends. **That one send uses the window up.** The
patient may instead **decline** ("I can't send this"), which closes the window too and tells the clinic.
A request is **never extended**: if the clinic needs something more, more time or more files, staff make
another request (Q15).

**The request** is a clinic-signed object (ES256, domain `"mycarlos-send/1 request-signature"`), canonical
JSON, **at most 2 KiB as a whole** (the field limits below do not guarantee that on their own, since a line
feed is two bytes once escaped: CARLOS checks the whole before it signs, and the app refuses a larger one,
`object_too_large`): `v`, `typ: "mycarlos-send-request"`, `request_ref` (**22 characters of `A-Za-z0-9_-`: a
random 128-bit handle**, made by CARLOS, never derived from a chart or patient id), `clinic_id`,
`recipient_id` (the link's binding), `provider` (the requesting provider's display name: 1 to 120 characters
under the name text rules), `need` and `why` (**plain words, 1 to 512 bytes each**, under the body text rules;
staff keep them to what is needed, since they are shown on the patient's screen and kept in the vault),
`created_at`, `expires_at` (**at most 30 days** after `created_at`; the default is 7; fixed once made, never
extended), `max_files` (1 to 10; the default is 3),
`max_bytes` (the files' **plaintext** bytes in total, 1 byte up to the phase's message limit; see rule 6 for how
the portal, which sees only sealed sizes, applies it) and `kid` (the clinic signing key). It is **sealed to the
device's own key** (see "Sealing": "The upload request's seal") before it reaches the portal, which holds only these fields: `request_ref`, the account,
`created_at`, `expires_at`, `max_files`, `max_bytes` and the state below.

**Every accepted device gets the request.** A patient may have several accepted devices, each its own link
with its own keys. As for a delivery (mycarlos-delivery.md), CARLOS seals **one copy of the same signed
request to each of the patient's accepted devices**; every copy carries the same `request_ref`, and the
portal keeps **one window** for that `request_ref`, shared by all of them. The first `create` from any of the
devices reserves it, and the reservation belongs to that (device, `message_id`), never to the `message_id`
alone; another device's `create` then gets the closed-window 404 (rule 6), and its app shows the
request as closed. A device accepted after the request was made does not get it; staff make a new request
if that device is to answer. The app verifies the signature
against the link's pinned clinic keys and then the rules above (`check_request` in the reference), and **does
not show a request that fails**; so a dishonest portal cannot put words in the clinic's mouth.

**States** (kept by the portal; the clinic's system keeps its own copy and is the authority on withdrawal).
**No request state is signed**: the device learns every one of them from the portal (`GET
/api/mycarlos/upload-requests`), so on the device each is the portal's claim, including `withdrawn`. The app
shows a request that is not `open` only as "this request is closed", never as a verified clinic action; the
worst a dishonest portal can do with a state is close a window early, a denial of service like S-17.

| State | By | Means | Never means |
|---|---|---|---|
| `open` | portal (claim) | the clinic asked; the window has not been used and has not run out | that the patient has seen it |
| `reserved` | portal (claim) | one send is uploading against it; no other send can use the window | that anything has reached the clinic |
| `submitted` | portal (claim) | a send finished uploading against it; the window is used and closed for good | that the clinic has collected, filed or read it |
| `withdrawn` | clinic (its own record) for CARLOS; on the device a portal (claim), shown as "this request is closed" | the clinic took the request back before it was used | anything about a send that had already finished |
| `expired` | portal (claim) | the time ran out before any send used the window | that the patient did anything wrong |
| `declined` | portal (claim, on the device's request) | the patient said they will not send anything for this request; the window is closed | a reason (none is asked or kept), or anything about the patient's health |

Transitions: `open` to `reserved`, `withdrawn`, `expired` or `declined`; `reserved` to `open` (released),
`submitted` or `withdrawn`; the rest are final. A reserved request cannot be declined: the app cancels its
own upload first (which opens the request again), then declines. A reservation does **not** let the request expire under the upload, and a
reservation with no new part for `reservation_idle_seconds` (3600, a proposed default) is released, so a
crashed app cannot hold a window shut.

**The rules.**

1. **Every send names a live `request_ref`**, in the outer record (the portal checks it) and in the
   signed envelope (CARLOS checks it); the two must be equal (`pair_request_ref`).
2. **The window closes on submit, on expiry or when the clinic withdraws it.** The first accepted `create`
   against an `open` request reserves it in the same transaction that stores the outer record; `complete`
   turns the reservation into `submitted`; `cancel` before `complete`, or an idle reservation, opens it
   again; withdrawal ends it. The reservation's clock is **`reserved_at`, the time of the last part this
   send stored** (every accepted part, and the **first** `create`, set it; a retried `create` sets it only
   when it takes a lapsed reservation again, and otherwise changes nothing, so retrying `create` never keeps
   a window held). A part sent again with the bytes already held is accepted (200, nothing written) but is
   not a newly stored part and does not set it either: a client repeating one part cannot hold a window.
   A send whose **own** `expires_at` passes before `complete` (the device chooses it, at most 7 days)
   runs out: a part or `complete` after it is 422 `expired`, the send goes to `expired`, its parts are
   deleted and a request it held is open again, since no job would ever claim it.
3. **`complete` needs the window.** It succeeds **only while the request is reserved by this message and
   the reservation has not lapsed**. In every other case (the clinic withdrew the request, the reservation
   went idle for more than `reservation_idle_seconds`, another send took the window, or another send already
   submitted it) the answer is **the same 404 as any closed window**, the message goes to `cancelled` and its
   parts are deleted. **A lapsed reservation is lost even if nobody has taken the window yet**, so the answer
   never depends on a race with another send, and **there are never two completed sends for one window** (the
   reference proves it over every order of up to five events). A part stored after the reservation lapsed gets
   the same 404. `complete` again by the send that already completed is `200`, unchanged. **After a 404 at
   `complete` or at a part, the app starts a new `message_id`** (and a new content key): the cancelled
   message is a tombstone, so a `create` retried for it is `410 gone`, never recreated, whatever state the
   request is in. **The app sends `complete` right after the last part**, because the lapse runs from the last
   stored part.
4. **`complete`, a staff withdrawal, the patient's decline and the expiry sweep take the request row's lock
   first**, so exactly one wins, in the order they get the lock. A decline wins only over an `open` request
   (it is `409 send_in_progress` while the request is reserved); after it, a withdrawal is `200` with nothing
   to withdraw, and a `create` is the one closed-window 404. If `complete` wins, the request is `submitted`, the send goes on to
   the clinic's system and the withdrawal gets `409 already_submitted`. If the withdrawal wins, the request
   is `withdrawn` and `complete` gets the 404 above (message cancelled, parts deleted). If the sweep wins,
   an unused request is `expired`; a reserved request is never expired under its upload.
5. **A `create` retried by the same send** (same `message_id`, same outer record) is always `200` and stores
   nothing new. If its reservation had lapsed and the request is still `open`, the retry **takes the
   reservation again** (the message row is reused; that is the only write). If another send took the window
   or the request ran out, it is the one 404 and the message is cancelled: that first retry is the 404, and
   the message is then a tombstone, so any later retry for the same id is `410 gone`.
6. **A closed window answers 404 and says nothing else.** A `create` against a request that is unknown,
   another account's, used, withdrawn, expired, declined or reserved by another send, or made while the
   clinic's requested switch is off, gets **one answer, 404, with the
   same body for all of them**, so a refusal never tells whether the request ever existed. (Two answers do
   say something, and only for a live request of the device's own account, which the device already knows:
   `422 request_limit` when the send has more files or more bytes than the request allows, and the
   `200` for the **same** send retried, which is the idempotency rule, not a second window.) **`max_bytes`
   counts plaintext.** The portal sees only sealed sizes, each chunk 16 bytes larger, so it allows sealed
   file bytes up to `max_bytes + 16 × chunk_total`; CARLOS checks the plaintext itself after opening
   (`request_limit_exceeded`). Files of exactly `max_bytes` therefore pass both.
7. **`request_ref: null` is an any-time message.** It is accepted only while the clinic's switch
   `patient_send_any_time` is on (Q13; **off by default**), and otherwise refused, `422 request_required`.
   An any-time message has no request, so it has no request's file limit: the phase limits apply, and it
   lands in the **shared clinic queue**.
8. **CARLOS files only what it asked for**, whatever the portal checked: a message whose `request_ref` is not
   one CARLOS issued for that recipient, that is withdrawn, declined, or that another message already
   answered, is refused with a signed `refused` (`no_such_request`, `request_closed`;
   `request_limit_exceeded` for a message over the request's files or bytes); a message with no
   `request_ref` while CARLOS's own any-time switch is off is refused with `request_required`. A dishonest
   portal can skip its own checks; it cannot make CARLOS file a message the clinic did not allow.
   **A refused answer closes the request on both sides.** The portal's request is already `submitted`
   when the message completes, and it never reopens. So CARLOS closes its own request row as
   `answer_refused`, with the reason, in the same transaction as a signed `refused`, but **only for an
   authenticated answer**: the envelope's signature has verified against an accepted device of this
   recipient, the **signed** envelope's `request_ref` names an open request CARLOS issued for this
   recipient, and the reason is one of the allow-list `expired`, `too_large`, `type_not_allowed`,
   `active_content`, `scan_rejected`, `scan_unavailable`, `chain_mismatch`, `hash_mismatch` and
   `request_limit_exceeded` (all decided at or after the `request_ref` step of the adapter's fixed order).
   Every other refusal leaves the request as it is and shows the provider nothing: a refusal decided
   before the signature verified (`unsupported_version`, `bad_signature`, `device_not_accepted`,
   `key_revoked`, `clinic_mismatch`, anything the outer record alone decides) proves nothing about the
   patient, and the portal holds every open `request_ref`, so closing on it would let a dishonest portal
   put a false "the patient's answer was refused" into the clinic's own records (the S-23 class); the
   clinic-state reasons (`owner_group_missing`, `not_enabled`) say nothing about the answer; and
   `no_such_request`, `request_closed` and `duplicate_message` name no request of this message's own, or one
   already settled. A reason not on the allow-list, including any added later, leaves the request. The
   requesting provider sees "The patient's answer was refused (*the reason in plain words*). Make a new
   request if you still need the files." While CARLOS is re-asking by itself (below), the retry status
   takes the place of that manual instruction. Once no automatic retry is coming (the switch cancelled
   it, its deadline passed, or the reason is not re-asked), the provider sees the manual "Make a new
   request" instruction, never a retry status that will not happen. For `chain_mismatch` and
   `hash_mismatch` the plain words say the answer was damaged on the way, not that the patient did
   anything wrong.
   **A refusal that is not the patient's fault is re-asked by CARLOS itself** (decision 4): when the reason
   is `chain_mismatch`, `hash_mismatch` (damaged on the way) or `scan_unavailable` (the scanner stayed down),
   CARLOS makes a **fresh request** through the ordinary staff route: a new `request_ref`, the same
   words, the same requesting provider, the same `max_files` and `max_bytes`, and an `expires_at` as far
   from its making as the first request's was from its own. It tells the requesting provider ("The
   patient's answer was damaged on the way (or: could not be checked for viruses in time). CARLOS has
   asked the patient again."). The patient sees a new request card only when CARLOS issues the request.
   The first re-request is due immediately. After a fresh request receives another qualifying refusal,
   wait 1 hour before issuing the next one. After subsequent qualifying refusals wait 2 hours,
   then 4 hours, then 8 hours each time. Measure each delay from that refusal. A scheduler poll or
   a blocked slot does not advance the backoff.

   **Deadlines.** For damage on the way, the original request's `expires_at` is the deadline for the
   whole sequence. A `scan_unavailable` refusal has **its own deadline: 7 days after the refusal**
   (Ben, 14 Dec 2026). It arrives only when the message's own `expires_at` passes, up to 7 days after
   the patient sent it, so with the default 7-day request it comes at or after the request's end and
   the original deadline would never let CARLOS re-ask. Its re-request also **waits for the scanner**:
   CARLOS issues it only once the scanner answers again, so the patient is asked again when the clinic
   can scan what they send. At or after the deadline that applies, stop retrying and notify the
   requesting provider with the manual instruction. The original deadline stays the first request's:
   if the answer to a request CARLOS issued after a scanner outage is then damaged on the way after
   that first request has ended, it is not re-asked, and the provider sees the manual instruction.

   **Once settled, it stays settled.** A retry ends when CARLOS issues the fresh request, the deadline
   passes, the switch cancels it or the provider's own request replaces it. What the provider sees then
   ("CARLOS has asked the patient again", "Make a new request", or their own new request) stays the same
   on every later look; a later scheduler poll neither repeats the action nor changes the screen. A
   further qualifying refusal of the fresh request is a new refusal with its own retry.

   **The switch.** Turning off the clinic's requested sending switch cancels any pending retry, even
   during backoff or while waiting for the scanner; a qualifying refusal that **arrives while the switch
   is off** is not re-asked at all. Either way the provider sees the manual instruction, and turning the
   switch on again does not revive the retry.

   **The provider asks again first.** If the requesting provider makes a request of their own for this
   patient while CARLOS's re-request is still pending, theirs **replaces** the pending one: CARLOS
   cancels its retry and never issues it, even after the provider's request closes, so the patient is
   not asked twice. (CARLOS's own re-requests do not count as the provider's.) So only the patient's cap
   from point 9 can hold a retry: if the patient has three open requests, keep the retry pending until a
   slot is available and the delay has elapsed, subject to its deadline.
   The daily cap applies only to unsolicited (any-time) messages. These scheduling decisions are
   local to CARLOS. The signed objects and routes stay the same.
   A request the portal keeps
   `submitted` with no answer CARLOS can file or close still expires on CARLOS's side at its own
   `expires_at`, which is the provider's cue to ask again. **An answer CARLOS has collected is one it
   can still file or close:** while that answer waits for the scanner, its request stays open on
   CARLOS's side past its `expires_at`, until the answer is filed or refused. So a late
   `scan_unavailable` refusal of an answer the patient sent in time still finds its request open, closes
   it as `answer_refused` and is re-asked, and while it waits the provider's own open request for this
   patient is that one (point 9), so any request of their own comes after the refusal. **What counts is
   when CARLOS collects the answer, not when the patient completed it** (Ben, 14 Dec 2026): an answer
   completed before `expires_at` but collected after it (CARLOS was down, say) finds its request already
   expired, so its refusal is not re-asked and the provider sees "Make a new request". The patient sees the message refused and the
   request as used: the clinic may make a new request, or, while the any-time switch is on, the patient
   may send a new message without one.
9. **Single use is per request, not per patient.** A second request is a new `request_ref`; CARLOS decides
   how many open requests one patient may have: **up to 3 open requests per patient, at most one per
   requesting provider** (decision 7), so two providers can each have one open. A request counts as open
   until it is answered, declined, withdrawn, expired or closed as `answer_refused`. Requests have no
   "kind".
10. **The patient may decline.** `POST /api/mycarlos/upload-requests/{request_ref}/decline` (the device
    assertion; no body, no reason asked or kept) turns an `open` request of the device's own account into
    `declined`. The same decline again is `200`, nothing written; a request that is unknown, another
    account's or already closed gets the one closed-window 404; a reserved one gets `409 send_in_progress`.
    CARLOS learns of declines (and expiries) through the job route
    `POST /internal/carlos/mycarlos/upload-requests/closed`, and shows the requesting provider "declined by
    the patient" on the request. Each answer carries the next call's cursor, `after`: the last `seq` in the
    page, or, when nothing closed after the cursor, the request's own `after` unchanged (0 when it was left
    out), so CARLOS can always store it.
11. **No extensions.** `expires_at`, `max_files` and `max_bytes` are fixed when the request is made: the
    request is signed, and a staff create again with a different body is `409 request_conflict`. More time
    or more files means a new request with a new `request_ref`.

**What the patient sees.** The request card (who asked, what, why, until when, how many files), a Send step
and a Decline choice that are only offered while the request is live, and afterwards the sent record with the
ordinary states. A
closed request says "this request is closed" using what the app already knows about the request; it does not
learn that from the portal's 404.

## The inbox key is authenticated (a signed statement)

If the app took the inbox key from the portal's word, a dishonest portal could hand out its own key,
read everything and re-seal it to the real clinic: a total break with no trace. So **the key is named
by a statement the clinic signs**, which the app checks against the clinic signing keys the link
already pins (the same trust anchor as delivery manifests and acknowledgements):

`typ: "mycarlos-send-inbox-key"`, `v`, `clinic_id`, `kid` (must equal `b64url(sha256(public_key))`),
`public_key` (b64url, 32 bytes), `signer_kid` (the pinned signing key that signed it), `serial`
(an integer from 1, rising with each key), `not_before`, `not_after` (Unix seconds; validity **at most 30 days**) and `status` (`active` or
`revoked`). Statements are short-lived and re-signed by key-publish, so **expiry is the real
revocation channel** for a device that has not seen a revocation.

- The capabilities carry the statement (compact signed form; its canonical payload at most 2 KiB), and the portal may also
  carry earlier statements. The app **verifies the signature first**, then the rules above, and
  **seals only to an `active` key that is inside its validity** and whose `clinic_id` is the link's.
- **No rollback.** The app persists, per link, a **high-water mark**: the highest `serial` it has ever
  accepted and the `kid` that serial named, and **the set of every `kid` it has ever seen revoked**. It
  refuses any lower serial (`serial_rollback`: a dishonest portal replaying an older, still-unexpired
  statement), a statement for another clinic (`clinic_mismatch`), a statement at the high-water serial
  that names **another** `kid` (`serial_reused`: one serial names one key; the same `kid` at the same
  serial is a renewal), and **an active statement for a revoked `kid`, whatever serial it carries**
  (`revoked_wins`): a revoked key is never sealed to again, even if a later statement names it active.
  A revocation should also take a higher serial than the statement it revokes.
- **Rotation:** a new key gets a new statement with a higher `serial` and an overlapping validity; CARLOS
  keeps decrypting with the old key until nothing is waiting under it. **Revocation:** a statement with
  `status: "revoked"` for that `kid`; the app stops sealing to it at once.
- **CARLOS refuses what is sealed to a revoked key** and created after the revocation, with a signed
  `refused` / `key_revoked`; a message created before the revocation is still opened (the clinic holds the
  key). "Created" is the envelope's signed `created_at`, which is **the sending device's own claim**, so
  this exception is bounded by the message lifetime: `expires_at` is at most 7 days after `created_at`
  and CARLOS refuses an expired message, so **from 7 days after the revocation, everything sealed to the
  revoked key is refused**, whatever `created_at` it claims.
- **The sealed key names which statement it was sealed to** (`sealed_key_kid` in the outer record).
  CARLOS refuses a message sealed to a `kid` it does not hold.
- A statement that does not verify, or that names no active key, means **the app does not send** and
  says "this clinic's key could not be checked".
- The capabilities themselves are **not signed**: a dishonest portal can lower the limits or hide the
  feature, which is a denial of service, never a way to read a message. The app never raises a limit
  above its own ceilings because the capabilities say so. For that reason **nothing the patient is told
  about safety comes from the capabilities**: the standing notice is the app's own fixed text (see "Owner
  group and notices"), and there is no `notice` capability.

## Versioning, unknown fields and signed bytes

- Every signed or sealed object carries `v`, **exactly the integer `1`** (not `true`, not `1.0`, not
  `"1"`, not `null`). A parser that does not find exactly that refuses with `unsupported_version`
  before looking at any other field; a missing `v` is a missing field.
- **Strict parsing.** Every object has exactly the fields listed. An unknown or missing field is
  refused. There is no "ignore what you do not know" in a signed or sealed object.
- **Capabilities are additive**: new fields may appear in `v: 1`; a client ignores unknown fields
  there and never sends what the capabilities do not name.
- Approval freezes the v1 signed and sealed formats. A change to those formats uses a new `typ` and
  route set (`mycarlos-send/2`), served beside `/1`.
- **Canonical form is RFC 8785 (JCS) over I-JSON (RFC 7493):** keys sorted **by UTF-16 code unit**
  (RFC 8785 section 3.2.3), not by code point: U+10000 sorts before U+E000. Every contract key is ASCII,
  where the two orders agree, but a verifier compares the bytes it is given. No spaces, UTF-8, only
  strings, **integers in 0..2^53-1** and `null`. A float (`1.0`, `1e3`), `NaN`, `Infinity`, an integer
  above 2^53-1 or below 0, a **lone surrogate** (an escape such as `\ud800` with no partner) and objects
  or arrays **nested more than 8 deep** (the outermost object is depth 1; no v1 object goes deeper than
  4) are refused at parse (`not_json` or `bad_number`, never an uncaught exception, however deep the
  input). Escaping is only `"`, `\`
  and the controls below U+0020 (short forms `\b \t \n \f \r`, else lower-case `\u00xx`). **Implementers:
  use a real RFC 8785 serialiser.** In Java that is not Gson, whose HTML-safe escaping (`<`, `>`, `&`, `'`
  as `\u003c` ...) is NOT canonical and breaks every signature.
- **What is signed, exactly.** The compact form is `b64url(payload).b64url(signature)`, unpadded. (Every
  base64url value in this contract, here and in `sealed_key` and `public_key`, is unpadded and canonical,
  as in the check order below.) The
  **signature covers `frame(domain, payload)`**, where `payload` is the canonical bytes and `domain` is
  one of these, each ending the object's own purpose (the device key also signs request assertions and
  the clinic key also signs delivery manifests, so a signature made for one purpose can never be
  replayed as another):
  `"mycarlos-send/1 envelope-signature"`, `"... ack-signature"`, `"... recall-signature"`,
  `"... inbox-key-signature"`, `"... request-signature"`. Never the base64 text, never the payload alone. The fixture gives each
  signing input as bytes.
- **Check order, for every signed or sealed object:** (1) split the compact form at its one `.`; each
  half must be **unpadded, canonical base64url** (re-encoding the decoded bytes gives the same text, so
  the unused bits of the last character are zero), else `not_base64url`; nothing is parsed yet; (2) the
  signature over `frame(domain, payload)`, where `payload` is the decoded bytes; (3) the payload is valid
  UTF-8 JSON under the I-JSON rules above; (4) `canonical(parse(payload)) == payload` (`not_canonical`);
  (5) `v` is exactly 1 (`unsupported_version`), before any other field is read; (6) exactly the listed
  fields, then the field rules. Only base64url decoding comes before the signature: no JSON is parsed
  from bytes that have not verified.
- **One byte string per object.** After the signature and before any field is read, a verifier requires
  `canonical(parse(bytes)) == bytes`. A payload with unsorted keys, spaces, a key twice or a trailing
  line feed is refused (`not_canonical`), and so is base64url text that is not the canonical encoding of
  its bytes (`not_base64url`): an object has exactly one byte string and exactly one text.
- **Text rules** (the body and every name): NFC; no control character except a line feed in a body (so
  no C0 or C1, no U+2028 or U+2029), no format character (zero-width, byte order mark, left-to-right and
  right-to-left marks, bidirectional embeddings, overrides and isolates), no private-use or surrogate code point (**unassigned code points are allowed**, so the answer does not
  depend on an implementation's Unicode version; the categories are those of **Unicode 16.0**; the reference runs on its runtime's tables, Python 3.12 = 15.0, and no case depends on a changed code point); a name has no line feed and no leading or trailing white space. "Empty" means
  only Unicode White_Space characters.

## Identifiers and idempotency

- `message_id`: a UUID v4 **chosen by myCarlos** when the patient presses Send, written to the vault
  before any network use. `conversation_id` equals the first message's `message_id`. `attachment_id`: a
  random UUID v4 per attachment (it is in the outer record, so the portal can check the chain).
- `request_ref`: 22 characters of `A-Za-z0-9_-`, a random 128-bit handle **made by CARLOS** when staff create an
  upload request; unique per clinic, never reused, and never derived from a chart, patient or message id.
- **Ids are scoped to the device.** The portal's uniqueness is on (device, `message_id`); an id that
  belongs to another device, or does not exist, gets the same 404, so no device can probe for another's
  ids. A tombstoned id is never recreated.
- Every request that changes something is idempotent on its ids; the table fixes the answers. A lost
  acknowledgement is recovered by **reading the state** (`GET /sends/{message_id}`), never by sending
  the message again.
- **CARLOS keys its own filing on (device, `message_id`, `chain_head`)**: the same triple again issues
  the original acknowledgement again, byte for byte, and files nothing twice; the same (device,
  `message_id`) with a different `chain_head` is a signed refusal, `duplicate_message`.

| Request | Case | Answer | Effect |
|---|---|---|---|
| create | first request, against a live `request_ref` | 201 | created; the request is reserved |
| create | same outer record, byte for byte | 200 | nothing new stored; if its reservation had lapsed and the request is still `open`, the reservation is taken again (the only write) |
| create | same outer record again, after another send took the window or the request ran out | 404 | the one closed-window answer; the message is cancelled and its parts deleted |
| create | a `request_ref` that is unknown, another account's, used, withdrawn, expired or reserved by another send | 404 | the same answer and body for all of them: it says nothing about whether the request exists |
| create | `request_ref` null while the clinic's `patient_send_any_time` switch is off | 422 `request_required` | refused |
| create | `request_ref` null while `patient_send_any_time` is on | 201 | created; an any-time message, no request reserved |
| decline (device) | an `open` request of the device's own account | 200 | `declined` |
| decline (device) | the same request again, already declined | 200 | nothing written |
| decline (device) | a request reserved by a send | 409 `send_in_progress` | unchanged; cancel the upload first |
| decline (device) | unknown, another account's, or closed in any other way, or the requested switch off | 404 | the one closed-window answer |
| create | more files, or more bytes (`max_bytes` is plaintext: sealed file bytes over `max_bytes + 16 × chunk_total`), than the live request allows | 422 `request_limit` | refused |
| create | same `message_id` from this device, different outer record | 409 `send_conflict` | nothing changed |
| create | an id this device used and the portal deleted or cancelled (a tombstone), including one cancelled after a lost window at `complete` | 410 `gone` | never recreated: the app starts a new `message_id` |
| create | `expires_at` in the past | 422 `expired` | refused |
| create | `created_at` more than 300 s ahead of the portal's clock | 422 `bad_time` | refused |
| any | an id of another device, or none | 404 | the same answer: no existence oracle |
| envelope or chunk | first time | 200 | stored |
| envelope or chunk | same bytes again | 200 | nothing written |
| envelope or chunk | different bytes for the same place | 409 `chunk_conflict` | nothing changed |
| complete | all parts present, chain matches | 200 `received` | state `received`; the request becomes `submitted` |
| complete | again, once received | 200 | unchanged |
| complete | the request was withdrawn, expired, idle-released or taken by another send meanwhile | 404 | the one closed-window answer; the message is cancelled and its parts deleted; never a second completed send for the window |
| complete | a part missing, or a hash that does not chain | 422 `chain_mismatch` | unchanged |
| complete | after a cancel | 409 `cancelled` | unchanged |
| cancel | before complete | 200 | everything deleted, state `cancelled`; the request is `open` again |
| cancel | after complete | 409 `use_recall` | unchanged |
| recall | device-signed, for a received message | 200 | `recall_requested` |
| recall | the same recall again | 200 | nothing written |
| recall | for a deleted message | 409 `gone` | unchanged |
| result (CARLOS) | same outcome and acknowledgement again | 200 `recorded: false` | nothing written |
| result (CARLOS) | a different outcome for a finished message | 409 | conflict |
| result (CARLOS) | lease expired before the answer | 409 `lease_expired` | claimable again |
| CARLOS filing | a `request_ref` CARLOS did not issue, or issued for another recipient | n/a | a signed `refused`, reason `no_such_request`; nothing is filed |
| CARLOS filing | a request already answered by another message, withdrawn or declined | n/a | a signed `refused`, reason `request_closed`; nothing is filed |
| CARLOS filing | an authenticated answer (signature verified against an accepted device; the signed `request_ref` names an open request CARLOS issued for this recipient) refused for an allow-listed reason (for example `scan_rejected`, `scan_unavailable`, `request_limit_exceeded`) | n/a | the signed `refused`, and CARLOS's request row closed as `answer_refused` with the reason, in one transaction; the portal's request stays `submitted`; a new send needs a new request |
| CARLOS filing | a message naming an open request, refused before its signature verified (for example `bad_signature`, `device_not_accepted`) or for a clinic-state reason | n/a | the signed `refused`; CARLOS's request row stays open and the provider is shown nothing |
| request create (CARLOS staff) | first request for a `request_ref` | 201 | stored; one sealed copy is delivered to each of the patient's accepted devices |
| request create (CARLOS staff) | same body again | 200 | nothing written |
| request create (CARLOS staff) | a different body for the same `request_ref` | 409 `request_conflict` | nothing changed |
| request withdraw | an open or reserved request | 200 | `withdrawn` |
| request withdraw | the same request again | 200 | nothing written |
| request withdraw | a request already submitted (including one whose `complete` won the lock first) | 409 `already_submitted` | the message goes on to the clinic's system |
| request withdraw | a request that has already run out | 200 | nothing to withdraw; unchanged |

Concurrent **cancel and complete** are ordered by one row lock on the message: the first wins; the
other gets the 409 above.

## The objects

### The envelope (sealed; the portal never sees it)

Canonical JSON, **signed by the device's Ed25519 key** over `frame("mycarlos-send/1
envelope-signature", payload)`, then sealed (see "Sealing"). It holds everything personal.
**What is sealed.** The plaintext the content key seals is the ASCII compact signed form
`b64url(canonical payload).b64url(64-byte signature)`, unpadded (not the bare JSON); the sealed envelope is
that plus the 16-byte tag, so its smallest size is derived (`min_sealed_size` in the fixture), not a magic
number. The end-to-end vector includes the compact form with a FAKE signature of the right length.
**Budget:** the sealed envelope is at most **256 KiB**. That is sized for the worst case the contract
allows: ten clinic-signed copies, each carrying a manifest of up to 16 KiB (about 21 KiB as text), plus
the text and names, with room to spare; a parser refuses a manifest over 16 KiB and an envelope over the
budget. The fixture pins the **worst case** (ten 16 KiB manifests, a body of 8,192 escaped bytes, names of 120 emoji each):
252,903 bytes sealed, about **9 KB of headroom**, accepted by the checker (the envelope's `request_ref` is in it). A manifest is the clinic's compact
signed form and must match `^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$` (so it cannot escape), else `bad_manifest`.

| Field | Meaning |
|---|---|
| `v`, `typ` | `1`, `"mycarlos-send-envelope"` |
| `message_id`, `conversation_id` | UUIDs (see above). v1 has no replies, so **`conversation_id` must equal `message_id`** (`bad_conversation`) |
| `in_reply_to` | `null` (reserved) |
| `request_ref` | the upload request this message answers: 22 characters of `A-Za-z0-9_-`. `null` means an any-time message, accepted only while the clinic's `patient_send_any_time` switch is on (off by default), else refused (`request_required`). Must equal the outer record's (`pair_request_ref`) |
| `clinic_id`, `recipient_id`, `device_key_id` | the link's own; both the portal and CARLOS check them. Each is 1 to 128 characters of `A-Za-z0-9_.:-` (every id field in this contract is type-checked the same way) |
| `created_at`, `expires_at` | Unix seconds; `expires_at` at most 7 days after `created_at` |
| `body` | plain text, UTF-8, **at most 8,192 bytes**, under the text rules above. May be empty only if there is an attachment |
| `attachments` | at most **10** |

**No sender name, date of birth or health card number is carried.** Who the patient is comes from the
link's binding in CARLOS (`recipient_id` to the chart) and the device's signature, never from text the
message says about itself.

**Attachment descriptor:** `attachment_id`, `name` (display only: 1 to 120 characters under the text
rules; never a path: no `/`, `\`, `:` or NUL, not `.` or `..`), `media_type` (from the allow-list), `size`
(plaintext bytes), `sha256` (of the plaintext), `chunk_size` (always 4 MiB), `chunk_count` (must equal
`ceil(size / chunk_size)`), `chain_head` (see "The hash chain"), and `provenance`:
- `{"kind": "patient-original"}`: a file the patient added;
- `{"kind": "clinic-signed-copy", "delivery_id": …, "manifest": "<the clinic's own compact manifest,
  unchanged, at most 16 KiB>"}`: a document the clinic delivered, sent back as the **original signed
  bytes**, so the clinic can check its own signature. It must be a PDF. The sender cannot re-sign it.

**Provenance is a claim the receiver re-checks.** For a `clinic-signed-copy` CARLOS verifies, from the
bytes alone, its own signature and manifest and that the `delivery_id` and document hash are ones it sent
**to this recipient**, and stores the result as data (`matches_sent_document`,
`signature_valid_but_unknown_document`, `signature_invalid`, `not_signed`). A "Verified" label is never
copied across, and a patient upload never becomes a clinic-authored record: it stays "patient-submitted"
in every store.

### The outer record (visible to the portal)

The body of `POST /sends`, canonical JSON, at most 16 KiB; the device assertion's `request_hash` covers
it. It names sizes, hashes and random ids and **nothing personal**:

`v`, `typ: "mycarlos-send-outer"`, `message_id`, `recipient_id`, `device_key_id`, `clinic_id`,
`created_at`, `expires_at`, `request_ref` (the request it answers; the portal's lookup key),
`kind` (`message` means no attachments, `documents` otherwise),
`attachment_count`, `attachments` (each: `index`, **`attachment_id`**, `chunk_count`, `size` of the sealed
bytes, `chain_head`), `envelope_size`, `envelope_sha256` (of the sealed envelope), `chunk_total`,
`total_size`, `chain_head` (of the message), `sealed_key` and `sealed_key_kid`.

`sealed_key` is `b64url(enc || ciphertext)` of the HPKE seal of the 32-byte content key, **exactly 80
bytes** (32 for the encapsulated key, 32 for the key, 16 for the tag), unpadded.

**The portal checks:** the assertion; the ids against the device; the version; the clock (`created_at`
not more than 300 s ahead, `expires_at` not past); that the **`request_ref` names a live request of this
device's account** (one 404 for every way a window can be closed or absent, see "Upload requests"), and
that the files fit what the request allows (its `max_bytes` is plaintext, so sealed file bytes up to
`max_bytes + 16 × chunk_total`); that every attachment's sealed size fits its
chunk count (every chunk but the last is full); that the totals add up; the sizes against the capabilities
and quotas; and, at `complete`, that the parts it holds chain to the heads in the record. It cannot check
anything inside. **What it learns, stated honestly:** that a message exists, when, for which device,
recipient and clinic, how many attachments and each one's size and chunk count (not name or type), the
total size, when each part arrived, and the states; and for an upload request its opaque `request_ref`, the
account, when it was made and when it ends, the most files and bytes it allows and its state. **It does not
learn what a request asks for, why, or which provider asked**: those words travel sealed to the device.
Padding the sealed envelope and the last chunk to
size buckets would hide the sizes; it is **not in v1** and is a named residual. **Decided (Ben, 9 Dec
2026): the sizes stay visible in v1, and the privacy notice says so.** Bucketing is tracked as a possible
next version in [carlos-portal#232](https://github.com/carlos-emr/carlos-portal/issues/232).

### The acknowledgement (signed by the clinic)

Canonical JSON signed with a clinic signing key (ES256) over `frame("mycarlos-send/1 ack-signature",
payload)`, at most 4 KiB: `v`, `typ: "mycarlos-send-ack"`, `message_id`, `clinic_id`, `recipient_id`,
`device_key_id`, `chain_head` (of the message it is about), `state`, `reason`, `scan`, `ref`, `at` and `kid`.

- `scan` is `"clean"` on every `filed`, `"rejected"` on a `refused` whose reason is `scan_rejected`, and
  `null` on every other acknowledgement (see "Virus scanning"). Any other combination is refused by the app.

- `state` is `collected`, `filed`, `refused`, `recalled` or `recall_refused`. `reason` is `null` except
  for `refused` (one reason from the fixed list below, including `key_revoked`) and `recall_refused` (`recall_too_late` or
  `recall_unknown_message`).
- `ref` is **22 characters of `A-Za-z0-9_-`: a random 128-bit handle**, never derived from a chart,
  message or patient id (it is shown to nobody and means nothing to the app).

ES256 signatures are randomised, so CARLOS **stores** the acknowledgement it signed and re-issues those
exact bytes on a repeat; it never re-signs. The app verifies it against the link's **pinned** clinic keys. It accepts only the transitions in the
state table; an acknowledgement it cannot verify, or whose `chain_head` is not its message's, is shown as
**unverified** and never as success.

### The recall request (signed by the device)

Canonical JSON signed by the device Ed25519 key over `frame("mycarlos-send/1 recall-signature",
payload)`, at most 1 KiB: `v`, `typ: "mycarlos-send-recall"`, `message_id`, `chain_head`, `clinic_id`,
`recipient_id`, `device_key_id`, `at`. See "Recall".

## Sealing

One 32-byte **content key** per message, random, **in memory only**. It is sealed to the clinic inbox key
with HPKE (base mode; X25519-HKDF-SHA256, HKDF-SHA256, ChaCha20-Poly1305; info
`"carlos-emr/mycarlos-send/v1"`) with the AAD `key_aad` in the fixture (ids and the sealed envelope's
hash). The envelope and every chunk are sealed with ChaCha20-Poly1305 under the content key:

- **nonce** (12 bytes): the attachment's position as 4 bytes (`0xFFFFFFFF` for the envelope), then the
  chunk's index as 8 bytes;
- **AAD:** the framed values in the fixture (`envelope_aad`, `chunk_aad`): they bind the message, the
  attachment, the chunk index and count, and the ids. A chunk moved to another place or message fails to
  open.

**The upload request's seal** (clinic to device, the one thing sealed in that direction). Each copy is sealed
exactly as a delivery copy (mycarlos-delivery.md, "The seal": HPKE base mode, DHKEM(X25519, HKDF-SHA256),
HKDF-SHA256, ChaCha20-Poly1305, one message) to that device's X25519 key, with:

- `info` `"carlos-emr/mycarlos-send/v1 request"`: its own, so a request copy never opens as a delivery copy
  or the reverse;
- AAD `frame("mycarlos-send/1 request", request_ref, recipient_id, device_key_id)`, each as UTF-8
  (`request.seal.aad` in the fixture), so the portal cannot move a copy to another device or recipient, or
  serve it under another `request_ref`;
- plaintext: the request's ASCII compact signed form `b64url(canonical payload).b64url(signature)`, as for
  the envelope. The sealed copy is `enc` (32 bytes) followed by the ciphertext (tag included).

The app opens the copy, then verifies the signature and the rules; a copy that does not open is not shown.

**An interrupted send is not resumed across a restart.** The content key is never written to disk, and a
fixed nonce under a key must never meet two different plaintexts. So a restart, a lock or a crash ends the
send: the app cancels what the portal holds and the patient presses Send again as a **new `message_id`**
(a new content key); the sent record keeps the first as "not sent: interrupted". Within the same run of
the app, with the vault unlocked, a dropped connection resumes from `GET /sends/{message_id}` (which
lists each part and whether it is held, with its SHA-256) and re-sends the **same bytes** for any part.

**Chunks.** An attachment is split into plaintext chunks of at most 4 MiB (the last may be shorter), each
sealed separately plus a 16-byte tag; at most 128 per attachment.

## The hash chain

So that nothing can be dropped, repeated, reordered or borrowed from another message without detection:

- `chain_start = sha256(frame("mycarlos-send/1 chain-start", message_id, attachment_id, chunk_count))`
  (ids as 16 bytes, the count as 8);
- `link_i = sha256(frame("mycarlos-send/1 chain-link", link_{i-1}, i, sha256(sealed_chunk_i)))`, with
  `link_{-1} = chain_start`;
- an attachment's `chain_head` is the link after its last chunk;
- the message's `chain_head = sha256(frame("mycarlos-send/1 message", message_id,
  sha256(sealed_envelope), head_of_attachment_0, head_of_attachment_1, ...))`.

**Who checks what.** The portal recomputes every head from the ciphertext it holds (it can: the outer
record has the `attachment_id`s), which finds **corruption and loss**. It does **not** protect against the
portal: a dishonest portal can recompute any head. **The protective check is CARLOS's:** after opening, the
chain heads named inside the **signed envelope** must equal the heads it recomputes from what it fetched,
the outer record must describe the same message (`pair` cases in the fixture), and each attachment's
plaintext must match its `sha256` and `size`.

## Routes

All device routes use the existing **device assertion** (`X-MyCarlos-Device-Assertion`, `aud`
`carlos-patient-portal-device-api`, `request_hash` over method, path, query and the exact body; the `jti`
consumed before the operation, so a retry is re-signed). A failed assertion answers a generic 404; a
verified device that is refused gets 403 `device_removed` or `recipient_mismatch`. Every answer carries
`Cache-Control: no-store` and the error shape `{"code": ...}`; 429 adds `Retry-After`. Bodies are read
with the bounded reader.

| Method and path | Purpose | Answers |
|---|---|---|
| `GET /api/mycarlos/send-capabilities` | what the clinic can receive (below) | 200; 404 when not enabled |
| `POST /api/mycarlos/sends` | create: the outer record, naming a live `request_ref` | 201, 200, **404 (no live request: one answer for every closed window)**, 409, 410, 422 (including `request_required`, `request_limit`) |
| `PUT /api/mycarlos/sends/{message_id}/envelope` | the sealed envelope | 200, 404 (window lost), 409, 413, 422 (`bad_size`, `hash_mismatch`, `expired`) |
| `PUT /api/mycarlos/sends/{message_id}/attachments/{a}/chunks/{n}` | one sealed chunk (`X-Chunk-SHA256`); each stored part refreshes the reservation | 200, 404 (window lost), 409, 413, 422 (`bad_size`, `hash_mismatch`, `expired`) |
| `GET /api/mycarlos/sends/{message_id}` | state, and each part held with its SHA-256 | 200; 404 |
| `POST /api/mycarlos/sends/{message_id}/complete` | verify and close the upload, **only while the request is reserved by this message** | 200; **404 (window lost: the closed-window answer; the message is cancelled)**; 409; 422 (`chain_mismatch`, or `expired` once the send's own `expires_at` passed) |
| `POST /api/mycarlos/sends/{message_id}/cancel` | cancel, **only before complete** | 200; 409 `use_recall` |
| `POST /api/mycarlos/sends/{message_id}/recall` | the device-signed recall (compact) | 200 `recall_requested`; 409 |
| `GET /api/mycarlos/sends` | list states (`?after&limit`, at most 50) | 200 |
| `GET /api/mycarlos/upload-requests` | the device's own upload requests: the copy of each signed request sealed to this device, its state and expiry (`?after&limit`, at most 50) | 200; 400 `invalid_cursor` for a query it cannot read (checked before the assertion, so an unsigned caller with a bad query sees it too); 404 when not enabled or the requested switch is off |
| `POST /api/mycarlos/upload-requests/{request_ref}/decline` | the patient declines an open request (no body, no reason) | 200; 404 (the closed-window answer); 409 `send_in_progress` |

**Capabilities:** `versions` (`["mycarlos-send/1"]`), `enabled`, `phase`, `max_attachment_bytes`,
`max_message_bytes`, `max_attachments`, `chunk_size`, `media_types`, `inbox_key_statement` (compact
signed), `retention_days`, and the two clinic switches (Q13): **`requested_send`**
(`patient_send_requested`, **true by default**: the clinic issues requests and accepts their answers)
and **`anytime_send`** (`patient_send_any_time`, **false by default**). There is **no `notice` field**: the
capabilities are not signed, so the standing notice is the app's own fixed text. A client that finds no
capabilities (404) or `enabled: false` does not offer Send, and says why. Otherwise it offers Send
against a live, clinic-signed request while `requested_send` is true, and a new message without a request
while `anytime_send` is true; with both false it offers nothing and says the clinic is not accepting messages.

**Staff routes (CARLOS only; a staff assertion carrying `portal.upload_request.manage`, which only the
CARLOS right `_portal.upload_request` can obtain)**, the payment-request and booking-prompt pattern:

| Method and path | Purpose | Answers |
|---|---|---|
| `POST /internal/carlos/patients/{demographic_no}/upload-requests` | create a request: the opaque fields and one sealed copy of the signed request per accepted device (each with its `device_key_id`); idempotent on `request_ref` | 201, 200 (same again), 409 `request_conflict`, 409 `module_disabled` (the requested switch is off), 404, 422 |
| `GET /internal/carlos/patients/{demographic_no}/upload-requests` | the patient's latest requests with their portal state | 200 |
| `POST /internal/carlos/upload-requests/{request_ref}/withdraw` | withdraw an open or reserved request | 200, 409 `already_submitted`, 404 |

**Internal routes (CARLOS only; job `upload-sync`; the single permission `portal.upload_request.collect`)**,
the sign-up claim and result pattern. (The `portal.upload_request.*` names follow the payment-request
pattern, `portal.payment.*`, because the permission belongs to the request feature; they are intentionally
not under `portal.mycarlos.delivery.*`, which is the clinic-to-patient delivery family.)

| Method and path | Purpose | Answers |
|---|---|---|
| `POST /internal/carlos/mycarlos/sends/claim` | `{"limit": 1..20}`: complete, unexpired messages not under a lease, `FOR UPDATE SKIP LOCKED`, oldest first; each with a 32-byte lease token (returned once, stored as its SHA-256), lease 300 s (30 to 3600) | 200 |
| `GET /internal/carlos/mycarlos/sends/{id}/envelope` | the sealed envelope, under the lease | 200 octet-stream; 404 |
| `GET /internal/carlos/mycarlos/sends/{id}/attachments/{a}/chunks/{n}` | one sealed chunk, under the lease | 200 octet-stream; 404 |
| `POST /internal/carlos/mycarlos/sends/recalls` | `{"limit"}`: pending recalls, each with its device-signed recall object | 200 |
| `POST /internal/carlos/mycarlos/upload-requests/closed` | `{"after", "limit"}`: requests that closed without a send (`declined` or `expired`), oldest first, each `request_ref`, state, time (`closed_at`) and `seq`, with `after` for the next call; CARLOS records them on its own request rows. The call is also the expiry sweep, and numbers requests one call at a time, so `after` never skips one that closed late | 200 |
| `POST /internal/carlos/mycarlos/sends/{id}/result` | `{lease_token or recall, outcome, ack}` | 200; 409; 404 |

An unknown id, another clinic's message and a wrong token are the same 404 (constant-time compare, done
even when no row exists). The portal stores and relays the acknowledgement; it deletes the parts on
`filed`, `refused`, `expired`, `cancelled` and after a recall. An unreadable message must not starve the
queue (it is leased to a back-off), refused results are audited, and nothing personal is logged.

## What each state means

The patient sees these words and **no others about delivery**. Never "read", "seen", "reviewed" or "sent
to a clinician". `by` says who can make the claim true: the app, the **portal** (an unsigned claim the
device cannot verify), or the **clinic's system** (signed, verified against the link's pinned keys).

| State | By | Means | Never means |
|---|---|---|---|
| `queued` | app | kept in the sent record; nothing has been sent yet | that anything left this device |
| `sending` | app | parts are being uploaded in this run of the app | that the portal has all of it |
| `received` | portal (claim) | the portal says it holds every part and the chain it can recompute matches | that the clinic has it; or that the portal's own check protects against the portal |
| `collected` | clinic (signed) | the clinic's system fetched, opened and checked it | filed, seen or read by anyone |
| `filed` | clinic (signed) | stored in the clinic's pending-review queue, **not yet in a chart** | that any staff member has read, reviewed or acted on it |
| `refused` | clinic (signed), or the portal (claim) before the clinic collected it | not accepted, for one fixed reason; nothing is kept | a judgement about the content |
| `expired` | portal (claim) or app, **only before** a signed `collected` | the time ran out before the clinic's system collected it | that it was delivered |
| `recalled` | clinic (signed) | removed from the pending queue before it was accepted into a chart | that nobody saw it |
| `cancelled` | app and portal, before `complete` | the upload was stopped and everything deleted | anything about a completed message |

Transitions: `queued` to `sending` or `cancelled`; `sending` to `received`, `cancelled`, `expired` or
`refused`; `received` to `collected`, `refused`, `expired` or `recalled`; `collected` to `filed`, `refused`
or `recalled`; `filed` to `recalled`; the rest are final. "Recall requested" is a mark on `received`,
`collected` or `filed`, not a state; a signed `recall_refused` clears it.

**After a signed `collected`, only the clinic's signed `filed`, `refused` or `recalled` ends the message.**
The portal's own unsigned `refused` or `expired` is then shown as "the portal says …" and changes
nothing; CARLOS enforces `expires_at` itself (a signed `refused` with reason `expired` when it is past
and the message is not filed). If the clinic never answers, the screen says so after `expires_at` plus a
grace period ("no answer from the clinic's system: ask the clinic") and never claims delivery.

**Refusal reasons (fixed list):** `unsupported_version`, `bad_signature`, `device_not_accepted`,
`clinic_mismatch`, `expired`, `too_large`, `type_not_allowed`, `active_content`, `scan_rejected` (the virus
scanner found something in a file), `scan_unavailable` (the scanner stayed down until the message's time ran
out; nothing was released), `chain_mismatch`, `hash_mismatch`, `duplicate_message`, `owner_group_missing`,
`not_enabled`, `key_revoked`, and the four of the request window: `no_such_request` (CARLOS did not issue
it, or not for this recipient), `request_closed` (withdrawn, declined, or already answered by another
message), `request_required` (no `request_ref` while the clinic's any-time switch is off) and
`request_limit_exceeded` (more files or bytes than the request allowed).

## Virus scanning (Q5: required)

**Plain words.** Every file a patient sends is checked by a virus scanner before anyone at the clinic can
see it. If the scanner finds something, the whole message is refused and the patient is told so. If the
scanner is not working, the message waits, held back from staff, until it works again.

**Where it runs (decided, Ben, 9 Dec 2026: on the CARLOS host).** The scanner has to read the files, and the portal never can:
they are sealed to the clinic's inbox key (Q7, threat S-05). So the scan runs **where the clinic opens the
message**: CARLOS's adapter decrypts the parts into a **quarantine** (a directory confined by
`PathValidationUtils`, outside the document store, readable by no staff screen) and hands each file to
the scanner, **ClamAV** (`clamd`) on a local socket. In a single-host install that is the same machine as
the portal. Nothing leaves the quarantine (no inbox row, no queue item, no `Document`, no Messenger message)
until every file is `clean`. Scanning on the portal before CARLOS collects would mean giving the portal the
content key, which this contract rules out.

**Scan states** (kept by CARLOS per message, and per file):

| State | Means | What the patient sees | Never means |
|---|---|---|---|
| `pending_scan` | opened and checked, in quarantine, waiting for or under the scanner | `collected` ("received by the clinic's system; it is being checked") | that anyone has seen it |
| `scanner_unavailable` | the scanner did not answer (not running, timed out, an error); CARLOS retries with a back-off | `collected`, unchanged | that the file is unsafe; or that it was released without a scan |
| `clean` | every file passed | `filed` may follow, once the other checks pass | that the file is safe, accurate or harmless to open |
| `rejected` | the scanner reported a finding in at least one file | a signed `refused` with `scan_rejected`; the quarantine copy is deleted | a judgement about the patient |

Transitions: `pending_scan` to `clean`, `rejected` or `scanner_unavailable`; `scanner_unavailable` back to
`pending_scan` when the scanner answers again; `clean` and `rejected` are final.

- **Required means fail closed.** No setting releases a file that is not `clean`. There is no optional
  mode, and no "not scanned" label. **Amended (Ben, 15 Dec 2026):** with no scanner configured
  the adapter still starts and collects; each message stays in quarantine as
  `scanner_unavailable`, as for a scanner that is down, and is never filed unscanned. The scanner
  is a pluggable interface; ClamAV (`clamd`) is its first backend. (Before the amendment, CARLOS
  refused to enable the adapter without a configured scanner.) No signed object, field or fixture
  case changes: `scanner_unavailable` is never signed, and the patient sees `collected`.
- **Waiting.** While the scanner is down the message stays `collected` (signed) and in quarantine. When
  the message's `expires_at` passes with the scanner still down, CARLOS answers a signed `refused` with
  `scan_unavailable` and deletes the quarantine copy. A message that answered a request closes that
  request as refused on both sides (point 8 of the request window). CARLOS then re-asks the patient by
  itself under the rules in point 8 (decision 4): this refusal has its own deadline, **7 days after the
  refusal** (the request's own `expires_at` has usually passed by then; CARLOS kept the request open
  because it held the answer, point 8), and the re-request is issued only once the
  scanner answers again, so the patient is asked when the clinic can scan what they send. While the
  any-time switch is on, the patient may also send a new message without a request. The adapter shows administrators the count and the oldest age of messages waiting for the
  scanner, and audits each scanner outage.
- **Who is told** (decision 9). When the scanner has been down for **1 hour**, CARLOS raises its existing
  administrator alert; while the outage lasts it repeats it **once a day**; and **24 hours before the
  oldest waiting message would be refused** (`scan_unavailable`) it sends a final warning. The alerts carry
  counts and times only, never a patient or a file.
- **Keeping the scanner current** (decision 5). Updating ClamAV's signatures (`freshclam`) is the clinic's
  IT's job; CARLOS does not package or run the updates. A scanner with old signatures still answers
  "clean", so the administrator screen shows the date of the signatures it is using, next to the waiting
  count. Old signatures do not stop the scanner: there is no refusal on their age.
- **The acknowledgement says it.** A signed `filed` carries `scan: "clean"`; a signed `refused` with
  `scan_rejected` carries `scan: "rejected"`; every other acknowledgement carries `scan: null`.
  `pending_scan` and `scanner_unavailable` are never signed: the patient sees `collected` until the end.
- **What is not logged.** The scan audit row has the message id, the patient number, the scan state and the
  scanner's signature name for a finding; never a file name or any content.

## Recall (Q9): only before acceptance, by a signed request

The patient may ask for a message to be recalled while it is `received`, `collected` or `filed` (in the
pending queue). It is a **request**, said as one.

1. The app sends a **recall request signed by the device** (`message_id`, `chain_head`, `clinic_id`, the
   ids). The portal checks the device assertion and relays it (`recall_requested`); it cannot forge one.
2. CARLOS learns of it through the recalls route, **verifies the device signature against its
   accepted-device table and the `chain_head` against its own record**, and acts.
3. **Atomic rule:** the recall handling and "accept into a chart" take the same row lock on the inbound
   row; **the first wins** and the loser reads the other's result. CARLOS answers with a signed `recalled`
   (removed from the queue) or a signed `recall_refused` (`recall_too_late` when it is already in a chart,
   `recall_unknown_message` only for a message the clinic never held and the portal no longer holds).
4. After acceptance into a chart there is no recall: the screen says to contact the clinic.
5. **A recall that arrives before the clinic has claimed the message:** CARLOS stores the verified recall
   keyed by (device, `message_id`, `chain_head`), so a later claim of that message is answered with a
   signed `recalled` and nothing is filed; the portal also **withholds the message from claim while a
   recall is pending**. `recall_unknown_message` is never the answer for a message the portal still holds;
   it is only for a (device, `message_id`, `chain_head`) the clinic never held and the portal no longer holds.
6. **The recall must be about that message:** its `device_key_id`, `clinic_id`, `recipient_id`,
   `message_id` and `chain_head` must equal the message's (`recall_binding_cases`), else it is ignored.

## Limits and media types (defaults; a deployment advertises its own, never larger)

| | Phase 1 (database blobs) | Phase 2, video (object store) |
|---|---|---|
| Per attachment | 20 MiB | 512 MiB |
| Per message | 64 MiB | 1 GiB |
| Media types | `application/pdf`, `image/jpeg`, `image/png`, `image/heic` | those, plus `video/mp4`, `video/quicktime`, `video/webm` |

Hard ceilings the parser enforces whatever a deployment enables: 10 attachments, 8,192 bytes of text,
4 MiB chunks, 128 chunks per attachment, 7 days, a 256 KiB sealed envelope, a 16 KiB manifest, a 16 KiB
outer record, a 4 KiB acknowledgement, a 1 KiB recall, a 2 KiB inbox key statement and a 2 KiB upload
request. **Each object ceiling counts the object's canonical payload bytes** and is checked right after the
field set, before the field rules (`object_too_large`): the field limits alone do not bound the whole. Quota defaults the
portal enforces (proposed defaults, constants in `mycarlos_sends.py`): waiting bytes per device 2 GiB, per account 4 GiB, per clinic 50 GiB;
waiting messages per device 20, per account 50, per clinic 5,000; upload 64 chunks a minute per device;
breaching one is 429 `quota_exceeded` with `Retry-After`. How the portal counts them:

- **Waiting** means queued, received or collected with the send's own `expires_at` not yet passed. A send
  counts in full (its outer record's `total_size`) from its `create`, so a quota is checked once, at
  `create`, and is never found full halfway through an upload. A closed window is still the one 404
  first, and a `create` retried for a send already stored is never refused (it is already counted).
  `Retry-After` is 900 seconds: room comes back as the clinic collects and files, or as sends run out.
- **Per-minute caps** are per device, in fixed UTC minutes: 64 envelope and chunk uploads, and 60 calls
  to every other device route of this contract (create, status, `complete`, `cancel`, decline, the
  capabilities and the request listing). `Retry-After` is the seconds left in the minute. A use the
  cap itself refuses (the 429) is not counted. Any other answer is: the cap is charged once the
  device's signature checks out and before the route runs, so a 404 or 409 counts, which also limits
  probing.
- Creates of one account take turns on its row lock, so the device and account counts are exact; two
  accounts creating at the same moment can each pass the clinic's count by one send.

**Phase 2 is not available on database blobs**
(Q6): the capabilities stay `phase1` until an object store is configured.

Types are checked **by content** (magic bytes) on the sending side and again on the CARLOS side, which is
the check that counts. Never allowed: executables, scripts, archives, Office documents with macros. CARLOS
refuses PDFs with launch or script actions or sanitizes them by policy (`active_content`).

## CARLOS: where it lands, who may act, what is recorded

- **Creating a request:** a staff member with the new security object **`_portal.upload_request`** (write)
  and access to that patient's record (`isAllowedAccessToPatientRecord`) makes the request, only while the
  clinic's requested switch is on; the screen fills in 3 files and 7 days, allows up to 30 days, and offers
  no way to extend a request later (Q15). CARLOS records
  it (id, `request_ref`, patient, requesting provider, `max_files`, `max_bytes`, `expires_at`, status, and
  the request it re-asks, if any: decision 4), signs it with a clinic key, seals the words to the device and
  calls the staff route above. The reason shown to the patient is staff-written plain words (under the text
  rules); a staff member can withdraw an open request, and CARLOS expires it itself. **The cap (decision 7):
  up to 3 open requests per patient, at most one per requesting provider**; the screen says which request
  is still open when a new one would pass it.
- **Who may ask (decision 7):** the right `_portal.upload_request` can be given to **any role**: CARLOS
  Administration shows a checklist of the clinic's roles for it. **The `doctor` and `nurse` roles have it by
  default**; an administrator ticks or unticks the others, and each change is audited.
- **Adapter:** the job `upload-sync` (its own key; the single permission `portal.upload_request.collect`),
  polled about every 30 to 60 s. It
  fetches parts into the **quarantine** (confined by `PathValidationUtils`, outside the document store),
  decrypts chunk by chunk, and
  verifies in this order: the sealing key is one it holds; the signature of the envelope against the
  accepted-device table (a pending, removed or unknown device is refused, which also closes the portal's
  gap that it cannot know whether CARLOS approved a device); the ids; the clock; **the `request_ref`: one
  CARLOS issued for this recipient, not withdrawn, declined or already answered by another message, equal
  in the outer record and the signed envelope, with the files and bytes inside its limits; or, for a null,
  CARLOS's clinic and patient any-time switches on and the patient below the daily cap (a signed
  `refused` with `no_such_request`, `request_closed`,
  `request_required` or `request_limit_exceeded` otherwise)**; not already seen
  (the (device, `message_id`, `chain_head`) rule above); the chain heads in the signed envelope against
  what it recomputes; sizes and hashes; types by content; active content; and, for a
  `clinic-signed-copy`, the provenance check. **Then the virus scan** (Q5, "Virus scanning"): the files stay
  in quarantine until every one is `clean`. The request becomes answered in the same transaction that
  files the message, so two messages cannot both be filed against one request; a signed `refused` of an
  authenticated answer to an open request, for an allow-listed reason, closes it as `answer_refused` in
  the same transaction, and a refusal decided before the signature verified leaves it open (point 8 of
  the request window).
- **Where it lands (Q14, decided 4 Dec 2026): two paths.**
  - **An answer to a request** goes straight to the **requesting provider's inbox**. The message becomes a
    Messenger message **from the patient** to that provider, linked to the bound chart, marked "patient
    message via myCarlos, in answer to your request of ..., content not verified by the clinic". A document
    lands in the incoming-document queue as a document for the bound patient with status **pending**,
    routed to that provider's inbox (the same routing an incoming lab or fax uses). If the provider is
    inactive or gone, it goes to the shared clinic queue instead, marked so.
  - **An answer left unreviewed** (decision 8): an answer that has waited in a provider's inbox for **3
    working days** without being reviewed is also shown to the owner group, in the shared clinic queue's
    "waiting in a provider's inbox" list, marked with the provider and the age. It stays in the provider's
    inbox, which is still the first stop; whichever of them reviews it first clears it from the list.
  - **An any-time message** goes to the **shared clinic queue**, owned by the owner group (Q2), marked
    "patient message via myCarlos, not requested by the clinic, content not verified by the clinic". Staff
    file it from there: to a provider's inbox, or into the chart.
  - **One patient's any-time messages** (decision 6): CARLOS keeps a per-patient switch, **"may send at any
    time"**, on unless staff turn it off for that patient, and a **daily cap on any-time messages per
    patient** (5 a day by default, set by the clinic). A patient switched off, or over the day's cap, gets a
    signed `refused` with `request_required` for an any-time message, as when the clinic's own any-time
    switch is off, and the patient is told the clinic accepts messages from them only in answer to a
    request; answers to requests are never stopped by either. Both are CARLOS-only: the portal and the
    format do not change. Turning a patient's switch off or on is audited.
  - Either way nothing goes into the chart except by an explicit staff action that re-checks access.
    `Document.source` is `mycarlos-patient`; the provenance result, the scan result and the request it
    answers (or "not requested") are a visible line on the inbox or queue row and in the chart.
- **Wrong patient:** the chart is the **binding's** (`recipient_id` to the chart, set when the device was
  accepted), never a name the message says. Staff see the name from their own chart.
- **Authorization and audit:** two security objects: **`_portal.upload_request`** (write to create or
  withdraw a request; the staff right behind `portal.upload_request.manage`) and `_mycarlos_inbox` (read
  to see the queue, write to accept or reject, administrator by default), plus the existing
  patient-access checks. `LogAction` for request created, withdrawn, declined and expired; for a change of
  either clinic switch; for each scan result and each scanner outage; and for collected, filed, accepted
  into a chart, rejected and recalled (the job as the system provider; staff as themselves),
  each with the **request or message id and the patient number, never any text**. No message text and no
  request words in any log.
- **Owner group and notices (Q2):** the adapter does not start until an owner group is named. CARLOS
  shows the count and age of unreviewed messages, including answers left in a provider's inbox for 3
  working days (decision 8). The patient-facing notice is standing text (decision 10, the English text Ben
  chose): **"This is not for emergencies. If you need help now, call 911 or go to the nearest emergency
  department. The clinic may not read this for some days."** **No response time is promised anywhere.** The
  notice is **fixed text in myCarlos**; its translations follow this English text; it is never taken from the portal, which could otherwise change what a patient is
  told about safety. A clinic-specific notice, if ever wanted, would have to travel signed (for example in
  the inbox key statement) in a later version.

## myCarlos: the sent record and what it shows

- **A durable, encrypted sent record** (a new manifest field and history events, with its own vault
  format number taken at merge): `message_id`, `conversation_id`, link, person, times, state, the patient's
  own text, the attachment **descriptors** (and, for vault files, the record id; **Q3**: a descriptor only
  for any other file), the acknowledgements as received (kept as proof), a refusal reason and attempts.
  History events carry ids and states, never text or names. Older builds refuse the new format. Bounded
  (about 200 messages, pruned oldest-final-first with a visible note).
- **Review before Send:** the recipient, the person, the text, and every attachment with its name, type,
  size and provenance line. Send is explicit; there is no background send and no "always send".
- **Retries:** within a run, resume as above; across a restart, a new message. Cancel before `complete`
  deletes everything; after it, a signed recall request.
- **Desktop only in v1 (Q1).**

## Retention, deletion, revocation

- **Portal:** ciphertext for at most 7 days; deleted on `filed`, `refused`, `expired`, `cancelled` and
  after a recall. The scheduled `cleanup-transient-auth` ends what nobody touches again once the send's
  own `expires_at` passes: a queued send runs out (its parts deleted, `expired`, a request it held open
  again), a received send the clinic never collected goes to `expired` with its parts deleted, and a
  collected send keeps its state (only the clinic's signed answer ends it) but loses its parts, which no
  claim can read once its time passed. A send under a live lease is left to its job. A `create`
  retried for an expired send is `410 gone`, as for a cancelled one. Tombstones (no content) are kept **as long as the portal keeps its audit rows**
  (`audit_retention_days`, 9,150 days by default, decision 12). An upload request's row (opaque fields
  and state, no words) is kept until 7 days after it closes or expires, then replaced with a tombstone
  of its `request_ref` subject to the same retention setting. A removed device stops all uploads at once
  (403); its waiting messages are not collected.
- **myCarlos:** the sent record follows the vault's rules (hiding keeps; no permanent delete; older
  backups keep it), as decided (decision 12). The patient is told at Review that a filed message cannot be unsent once accepted into
  a chart.
- **CARLOS:** a filed message is a clinical record under the clinic's retention duty; deleting it is a
  clinic process, not a button in the app.
- **Link removed or clinic key changed:** a queued message for a removed link is refused locally and kept
  as "not sent: link removed". A clinic signing-key rotation affects verifying acknowledgements and inbox
  key statements (a signer not reachable from the link's pinned set means unverified, so the app does not
  send).

## Threat model additions

| # | Threat | Mitigation | Proved by |
|---|---|---|---|
| S-01 | Flooding the portal | quotas, per-minute caps, 7-day expiry, hard clinic ceiling, 429 | quota and rate tests |
| S-02 | Malicious file reaches staff | content allow-list both ends, no active content, size ceilings, **a required virus scan in quarantine before anything is released; scanner down means the message waits, never released unscanned** (Q5) | hostile fixtures; the scan-state and ack-scan cases |
| S-03 | Wrong patient | binding only; accepted device; signature; staff see their own chart's name | cross-patient, removed-device, pending-device cases |
| S-04 | Forged or replayed message | device signature over a domain-separated, canonical payload; unique ids; consumed `jti`; expiry | replay and tamper tests; `compact_cases` |
| S-05 | The portal reads or changes content | sealed to an inbox key the clinic signed for; AAD-bound ids; chain heads inside the signed envelope | the chain and pair cases |
| S-06 | The portal says "filed" when it was not | only a clinic-signed acknowledgement counts; portal claims are labelled | forged-acknowledgement tests |
| S-07 | A patient upload treated as clinic-authored or "verified" | provenance kinds re-verified from bytes, stored as a check result | altered-document and other-patient cases |
| S-08 | Duplicates | client ids, per-device scope, unique rows, CARLOS keyed on (device, message_id, chain_head) | duplicate-retry, kill-mid-upload, lost-acknowledgement tests |
| S-09 | Urgent matters sent to a queue nobody watches, or to a provider who is away | standing notice saying what to do in an emergency (decision 10); refuses to enable without an owner group; unreviewed count and age; answers unreviewed in a provider's inbox for 3 working days reach the owner group (decision 8) | the enable refusal |
| S-10 | Personal text in logs or errors | route templates only; generic errors; no body in telemetry | log-content tests |
| S-11 | Key compromise or rotation | signed inbox key statements with serial, validity and revocation; per-link device keys | `inbox_key_cases` |
| S-12 | Hostile text | the text rules; plain text only; never rendered as markup | `text_cases` |
| S-13 | Recall used to alter a chart, or forged | device-signed recall; verified by CARLOS; one lock, first wins; never after a chart | recall cases and the race test |
| S-14 | **Key substitution by the portal** | the inbox key is named only by a signed statement checked against the pinned clinic keys | `inbox_key_cases`; a test with a forged statement |
| S-15 | **Nonce reuse after a crash** | the content key is never persisted; a restart is a new message and a new key | the interrupted-send rule |
| S-16 | **Existence oracle across devices** | ids scoped to the device; the same 404 for another's or none | the idempotency rows |
| S-17 | **A dishonest portal lowers limits or hides the feature** | a denial of service only; capabilities carry no key and no secret | stated residual |
| S-18 | **Inbox-key rollback or replay** | per-link high-water serial and its kid, one key per serial, a revoked kid never trusted again, 30-day statements, `key_revoked` refusal | `inbox_key_cases` |
| S-19 | **Recall that lands before the claim, or about another message** | stored recall keyed by (device, message_id, chain_head), portal withholds from claim, binding check | `recall_binding_cases` |
| S-20 | **An unsolicited upload** (a patient or the portal sends what the clinic never asked for) | while `patient_send_any_time` is off (its default), every send names a live `request_ref` (portal check); **CARLOS files only a request it issued, or an any-time message while its own any-time switch is on,** and answers a signed `refused`, so a portal that skips its checks still cannot get a message filed against the clinic's choice | `request_required`, `no_such_request` cases; the admission cases |
| S-21 | **Replay or reuse of a closed window, or two completed sends for one window** | single use: reserved at create, `submitted` at complete, and `complete` needs the live reservation of this message; `complete`, decline, withdrawal and expiry take the request row's lock; closed on decline, expiry or withdrawal; CARLOS marks the request answered in the same transaction that files the message, or closes it as `answer_refused` in the same transaction as a signed refusal of an authenticated answer (never for a refusal decided before the signature verified) | the admission, complete, withdraw and sequence cases; the property test over every order of up to five events |
| S-22 | **A closed window shows whether the request ever existed** | one 404 with one body for every closed, used, unknown, other-account or reserved-by-another case | `not_found` admission cases |
| S-23 | **A forged request** ("your clinic asks you to send ...") from a dishonest portal | the request is clinic-signed (ES256, own domain), checked against the pinned keys, and the app shows nothing that fails; it is sealed to the device so the portal cannot read or alter the words | `request_cases`; the signing-domain test |
| S-24 | **Request words leak** | sealed to the device, never in the portal's record or any log; the portal learns only the opaque fields | `portal_does_not_learn` |
| S-25 | **A stuck reservation holds a window shut** | the reservation lapses after `reservation_idle_seconds` of no new part and `cancel` reopens it | the idle-reservation admission cases |

## Conformance

A component is conformant when it passes the fixture: the chain vectors (including those that must
differ), the nonce and AAD bytes, the signing inputs, the canonical and compact payload cases, the one
**end-to-end consistent message** (the outer record, the envelope and the chunk hashes agree with each
other), the accept and refuse lists for the outer record, envelope, pair, acknowledgement, recall,
inbox key statement and **upload request**, the **portal's admission cases** (open, used, withdrawn,
expired, declined, reserved, another account's, over the limits, null `request_ref` with each setting of
the two clinic switches), the **decline cases**, the clock and text cases, the state transitions of
messages, of requests and of the **scan**, the acknowledgement's `scan` rule, the idempotency table and the route list. A **second test adapter** (a minimal gateway with different limits and no `phase2_video`) runs the
same lists, so "wrong clinic, revoked link, altered document, unsupported gateway, interruption,
duplicate retry" are exercised against more than one implementation. The fixture contains no keys,
signatures or randomness; the signature and HPKE checks are done by the implementations' own tests with
FAKE keys.

## Not in this contract

- **Replies** (Q11), **phones** (Q1), **dependents and guardians** (Q8).
- An **extension** of a request by staff (make a new one, Q15), **more than one send per request**, and a
  **reason** for a decline: all deliberately absent from this version; each would be a decision of its own.
- **Scanning on the portal**: the portal cannot read what it holds (Q5, Q7).
- **Size bucketing** of sealed parts (stated residual above; [carlos-portal#232](https://github.com/carlos-emr/carlos-portal/issues/232)).
- **Anything in CARLOS beyond the adapter's contract**: the chart screens and the queue wording.
- **Server code, schema and migrations**: built in the rollout below.

## Rollout

`P0` the two modules `patient_send_requested` and `patient_send_any_time`, already keys in the
per-clinic module switches (#96, `modules.py`), get this contract's defaults and gates; `P1` portal device routes, tables, quotas (PostgreSQL grants and the
nginx limits are `deploy/` changes for Ben to queue); `P2` the internal claim, read, recalls and result
routes and the `upload-sync` job; `P3` the upload-request table, the staff routes, the device list and
decline routes and the closed-requests job route; `C1` the inbox key, its signed statement, the job and
flags in CARLOS; `C1b` the request table, service, the `_portal.upload_request` right, the staff screen to
ask a patient, and the two switches in Administration; `C2` the adapter with a fake portal; `C2b` the
quarantine and the scanner hook with its ClamAV backend (Q5), **before `C3` can be enabled**; `C3` the
filing (the requesting provider's inbox and the shared clinic queue), the security objects, the audit and
the recall handling; `C4` operator documentation (installing ClamAV on the CARLOS host, and the clinic
IT's part: keeping its signatures current; the scanner alerts of decision 9);
`M1` the types, sealing, chunking, the sent record and a fake gateway in myCarlos; `M2` the upload client,
outbox, recall and acknowledgement and statement checks; `M3` the screens in seven languages; `M4` the
second adapter and the interoperability tests. Contract first; the three repositories test against one
fixture.
