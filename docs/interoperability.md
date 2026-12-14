# Interoperability

- **Covers:** the patient identity shapes the portal validates against FHIR and HL7 v2 targets.
- **For:** CARLOS and other EMR integrators.
- **Source of truth:** `carlos_patient_portal/interop.py`, `interop_profiles/` and
  `routes/fhir.py`.
- **Last verified:** against main `062a65d93c3`, 8 Dec 2026.

## Interoperability Contract

The MVP interoperability scope is intentionally narrow: this package validates the patient identity
data shape this portal slice owns against concrete FHIR and HL7 targets without claiming a complete
general-purpose exchange server:

- FHIR target: R4 `CapabilityStatement`, `Patient`, `DocumentReference`, `Organization`,
  `Practitioner`, `OperationOutcome`, and search `Bundle` resources under `/fhir`. Resources are
  built with `fhir.resources==5.1.1`, and generated examples are checked in CI with the official
  HL7 FHIR validator CLI. Searches support the parameters declared in `/fhir/metadata`, including
  `_id`, `_count`, `_offset`, and `DocumentReference.subject`. Bundle totals cover all matches and
  canonical previous/next links use `PATIENT_PORTAL_PUBLIC_BASE_URL`. A search with `_count=0`
  returns only the total visible matches and its self link. Authentication uses a
  patient-scoped portal Bearer session and is explicitly not SMART on FHIR.
- HL7 v2 target: v2.5.1 ADT A04 patient-registration trigger using HL7apy validation plus the
  packaged CARLOS profile artifact
  `carlos_patient_portal/interop_profiles/carlos_patient_registration_adt_a04_v251.json`. The
  message emits CARLOS demographic number and HCN/HIN as repeated `PID-3` identifiers and emits
  email using `PID-13` XTN email components.

Future CARLOS integration work should reuse this module or replace it with a stricter CARLOS profile
before exposing additional clinical exchange endpoints.
