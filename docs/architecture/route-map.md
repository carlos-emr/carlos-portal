# Route map

- **Covers:** every route the portal can register, with its methods, portal module and handler,
  and the settings that decide whether it exists.
- **For:** contributors and reviewers.
- **Source of truth:** `carlos_patient_portal/main.py` and `modules.py`. `tests/test_docs_drift.py`
  fails when a route's path, methods, module or handler differs from its row, when a route has no
  row or a row no route, and when a route is listed twice. The "Registered when" table is not
  checked.
- **Last verified:** against main `062a65d93c3`, 8 Dec 2026.

Every route the portal can register, as listed from the application built the way
`tests/test_module_gate.py` builds it: development, the internal API on, and every feature switch
on. That is the most routes the portal can ever have: 136 (131 handlers, FastAPI's four
development documentation routes, and the `/static` mount). A real deployment registers fewer.
See the [documentation index](../index.md) for the other guides.

## What decides whether a route exists

Routes are registered in `carlos_patient_portal/main.py` (`register_app_routes`). Some depend on
settings (see [Configuration](../configuration.md#every-setting)):

| Routes | Registered when |
|---|---|
| `/internal/carlos/...` | `PATIENT_PORTAL_INTERNAL_API_TOKEN` is set |
| `/auth/sign-up` | `PATIENT_PORTAL_SELF_SIGNUP_ENABLED=true` |
| `/dev/admin/...` | development, with `PATIENT_PORTAL_ENABLE_DEV_ADMIN=true` |
| `/api/docs`, `/api/redoc`, `/api/openapi.json`, `/docs/oauth2-redirect` | development |
| myCarlos device and portal routes | `PATIENT_PORTAL_MYCARLOS_DELIVERY_ENABLED=true` |
| myCarlos mailbox routes | delivery and `PATIENT_PORTAL_MYCARLOS_MAILBOX_ENABLED=true` |
| myCarlos device approval routes | delivery, mailbox and `PATIENT_PORTAL_MYCARLOS_APPROVAL_ENABLED=true` |
| myCarlos availability (notification) routes | delivery and `PATIENT_PORTAL_MYCARLOS_AVAILABILITY_ENABLED=true` |
| myCarlos send routes (upload requests, send capabilities, inbox key statement, sends and their upload-sync collection) | delivery and `PATIENT_PORTAL_MYCARLOS_SEND_ENABLED=true` |

A route that is not registered answers as an unknown path (404).

## Modules

`carlos_patient_portal/modules.py` assigns every route to one
[portal module](../glossary.md#portal-module), or to the [always-on](../glossary.md#always-on-route)
set, by handler (`<module under the package>:<function>`), never by path prefix.
`tests/test_module_gate.py` fails the build on a route missing from that inventory, on an entry
whose route no longer exists, and on a route type the gate was not written for. A new route
therefore needs a `ROUTE_MODULES` entry in the same change.

While a module is off, its patient- and device-facing routes answer exactly as an unknown path
does (the same 404 page, JSON body or FHIR OperationOutcome). The `/internal/carlos/...` routes
of a module are classified but not gated. On main today nothing stores a clinic's switches yet, so
every module reads as on; the clinic switches, the internal routes' own "module off" answer and
navigation that hides an off module are later steps. [The module gate](module-gate.md) explains
it in full.

The Module column below gives the `PortalModule` value, or "always on".

## Routes

### Public pages, health and static files

| Method | Path | Module | Handler |
|---|---|---|---|
| GET | `/` | always on | `routes/public.py` `index` |
| GET | `/health` | always on | `routes/public.py` `health` |
| GET | `/internal/health/db` | always on | `routes/public.py` `database_health` |
| GET | `/internal/metrics` | always on | `routes/public.py` `operational_metrics` |
| GET | `/internal/readiness` | always on | `routes/public.py` `readiness` |
| GET | `/locale/{locale_code}` | always on | `routes/public.py` `select_locale` |
| GET | `/static` | always on | static files |

### Sign-in, activation, recovery and sign-up (`/auth`)

| Method | Path | Module | Handler |
|---|---|---|---|
| GET | `/auth/activate` | always on | `routes/activation.py` `activation_page` |
| POST | `/auth/activate` | always on | `routes/activation.py` `activate_invite` |
| GET | `/auth/email-change/confirm` | always on | `routes/auth.py` `email_change_confirm_page` |
| POST | `/auth/email-change/confirm` | always on | `routes/auth.py` `confirm_email_change_submission` |
| POST | `/auth/login` | always on | `routes/auth.py` `login` |
| POST | `/auth/logout` | always on | `routes/auth.py` `logout` |
| POST | `/auth/mfa/language` | always on | `routes/auth.py` `select_mfa_language` |
| POST | `/auth/mfa/resend` | always on | `routes/auth.py` `resend_mfa` |
| POST | `/auth/mfa/verify` | always on | `routes/auth.py` `verify_mfa` |
| GET | `/auth/password-reset` | always on | `routes/auth.py` `password_reset_request_page` |
| GET | `/auth/password-reset/complete` | always on | `routes/auth.py` `password_reset_complete_page` |
| POST | `/auth/password-reset/complete` | always on | `routes/auth.py` `complete_reset` |
| POST | `/auth/password-reset/request` | always on | `routes/auth.py` `request_reset` |
| GET | `/auth/session` | always on | `routes/auth.py` `read_session` |
| GET | `/auth/sign-up` | `self_signup` | `routes/signup.py` `sign_up_page` |
| POST | `/auth/sign-up` | `self_signup` | `routes/signup.py` `submit_sign_up` |

### Patient pages (`/portal`)

| Method | Path | Module | Handler |
|---|---|---|---|
| GET | `/portal` | always on | `routes/portal.py` `portal_dashboard` |
| GET | `/portal/account` | always on | `routes/portal.py` `portal_account` |
| POST | `/portal/account/contact` | always on | `routes/portal.py` `portal_account_contact` |
| POST | `/portal/account/contact/confirm-phone` | always on | `routes/portal.py` `portal_account_confirm_phone` |
| POST | `/portal/account/contact/resend-phone` | always on | `routes/portal.py` `portal_account_resend_phone` |
| POST | `/portal/account/mfa` | always on | `routes/portal.py` `portal_account_mfa` |
| GET | `/portal/account/mycarlos/devices/{device_key_id}/remove` | `mycarlos_link_pickup` | `routes/mycarlos_portal.py` `removal_confirmation` |
| POST | `/portal/account/mycarlos/devices/{device_key_id}/remove` | `mycarlos_link_pickup` | `routes/mycarlos_portal.py` `remove_linked_device` |
| POST | `/portal/account/password` | always on | `routes/portal.py` `portal_account_password` |
| GET | `/portal/email-passwords` | `document_passwords` | `routes/portal.py` `portal_email_passwords` |
| POST | `/portal/email-passwords/{email_password_id}/reveal` | `document_passwords` | `routes/portal.py` `reveal_portal_email_password` |
| GET | `/portal/help` | `help_contact` | `routes/portal.py` `portal_help` |
| POST | `/portal/logout` | always on | `routes/portal.py` `portal_logout` |
| GET | `/portal/messages` | `clinic_messages` | `routes/portal.py` `portal_messages` |
| GET | `/portal/messages/payment/{payment_request_id}` | `payment_requests` | `routes/portal.py` `portal_payment_request` |
| GET | `/portal/messages/{prompt_id}` | `clinic_messages` | `routes/portal.py` `portal_message` |
| POST | `/portal/messages/{prompt_id}/choice` | `self_booking` | `routes/portal.py` `portal_message_choice` |
| POST | `/portal/messages/{prompt_id}/decline` | `self_booking` | `routes/portal.py` `portal_message_decline` |
| GET | `/portal/mycarlos` | `mycarlos_link_pickup` | `routes/mycarlos_portal.py` `linking_page` |
| POST | `/portal/mycarlos/code` | `mycarlos_link_pickup` | `routes/mycarlos_portal.py` `linking_code` |
| POST | `/portal/mycarlos/mfa` | `mycarlos_link_pickup` | `routes/mycarlos_portal.py` `linking_mfa` |
| GET | `/portal/preferences` | always on | `routes/portal.py` `portal_preferences` |
| POST | `/portal/preferences` | always on | `routes/portal.py` `portal_save_preferences` |
| POST | `/portal/session/keepalive` | always on | `routes/portal.py` `portal_session_keepalive` |

### Patient JSON API (`/api/patient`)

| Method | Path | Module | Handler |
|---|---|---|---|
| GET | `/api/patient/email-passwords` | `document_passwords` | `routes/portal.py` `list_patient_email_passwords` |
| POST | `/api/patient/email-passwords/{email_password_id}/reveal` | `document_passwords` | `routes/portal.py` `retrieve_patient_email_password` |

### myCarlos device API (`/api/mycarlos`)

| Method | Path | Module | Handler |
|---|---|---|---|
| GET | `/api/mycarlos/anchors` | `mycarlos_link_pickup` | `routes/mycarlos_mailbox.py` `anchors` |
| POST | `/api/mycarlos/availability/handles` | `mycarlos_link_pickup` | `routes/mycarlos_availability.py` `bind_push_handle` |
| POST | `/api/mycarlos/availability/revocations` | `mycarlos_link_pickup` | `routes/mycarlos_availability.py` `acknowledge_device_revocation` |
| GET | `/api/mycarlos/availability/subscriptions` | `mycarlos_link_pickup` | `routes/mycarlos_availability.py` `list_subscriptions` |
| POST | `/api/mycarlos/availability/subscriptions` | `mycarlos_link_pickup` | `routes/mycarlos_availability.py` `enroll_subscription` |
| DELETE | `/api/mycarlos/availability/subscriptions/{subscription_id}` | `mycarlos_link_pickup` | `routes/mycarlos_availability.py` `revoke_subscription` |
| DELETE | `/api/mycarlos/availability/waiting` | `mycarlos_link_pickup` | `routes/mycarlos_availability.py` `give_up_waiting_key` |
| POST | `/api/mycarlos/availability/waiting` | `mycarlos_link_pickup` | `routes/mycarlos_availability.py` `anything_waiting` |
| POST | `/api/mycarlos/availability/waiting-keys` | `mycarlos_link_pickup` | `routes/mycarlos_availability.py` `register_waiting_key` |
| DELETE | `/api/mycarlos/availability/waiting-keys/{key_id}` | `mycarlos_link_pickup` | `routes/mycarlos_availability.py` `revoke_waiting_key` |
| GET | `/api/mycarlos/clinic-keys` | `mycarlos_link_pickup` | `routes/mycarlos.py` `refresh_mycarlos_clinic_keys` |
| GET | `/api/mycarlos/deliveries` | `mycarlos_link_pickup` | `routes/mycarlos_mailbox.py` `deliveries` |
| GET | `/api/mycarlos/deliveries/{delivery_id}` | `mycarlos_link_pickup` | `routes/mycarlos_mailbox.py` `download` |
| POST | `/api/mycarlos/deliveries/{delivery_id}/receipt` | `mycarlos_link_pickup` | `routes/mycarlos_mailbox.py` `receipt` |
| POST | `/api/mycarlos/device-approval-requests` | `mycarlos_link_pickup` | `routes/mycarlos_approval.py` `candidate` |
| GET | `/api/mycarlos/device-approval-requests/{request_id}` | `mycarlos_link_pickup` | `routes/mycarlos_approval.py` `status` |
| GET | `/api/mycarlos/device-approval-versions` | `mycarlos_link_pickup` | `routes/mycarlos_approval.py` `versions` |
| GET | `/api/mycarlos/device-approvals` | `mycarlos_link_pickup` | `routes/mycarlos_approval.py` `approver_list` |
| POST | `/api/mycarlos/device-approvals/{challenge_id}` | `mycarlos_link_pickup` | `routes/mycarlos_approval.py` `approve` |
| POST | `/api/mycarlos/device-approvals/{request_id}/code` | `mycarlos_link_pickup` | `routes/mycarlos_approval.py` `submit` |
| POST | `/api/mycarlos/device/remove` | `mycarlos_link_pickup` | `routes/mycarlos.py` `remove_mycarlos_device` |
| GET | `/api/mycarlos/link` | `mycarlos_link_pickup` | `routes/mycarlos.py` `recover_mycarlos_link` |
| POST | `/api/mycarlos/link` | `mycarlos_link_pickup` | `routes/mycarlos.py` `link_mycarlos_device` |
| GET | `/api/mycarlos/send-capabilities` | `mycarlos_link_pickup` | `routes/mycarlos_send.py` `send_capabilities` |
| POST | `/api/mycarlos/sends` | `mycarlos_link_pickup` | `routes/mycarlos_send.py` `create_send_route` |
| GET | `/api/mycarlos/sends/{message_id}` | `mycarlos_link_pickup` | `routes/mycarlos_send.py` `get_send` |
| PUT | `/api/mycarlos/sends/{message_id}/attachments/{attachment}/chunks/{chunk}` | `mycarlos_link_pickup` | `routes/mycarlos_send.py` `put_chunk` |
| POST | `/api/mycarlos/sends/{message_id}/cancel` | `mycarlos_link_pickup` | `routes/mycarlos_send.py` `cancel_send_route` |
| POST | `/api/mycarlos/sends/{message_id}/complete` | `mycarlos_link_pickup` | `routes/mycarlos_send.py` `complete_send_route` |
| PUT | `/api/mycarlos/sends/{message_id}/envelope` | `mycarlos_link_pickup` | `routes/mycarlos_send.py` `put_envelope` |
| GET | `/api/mycarlos/upload-requests` | `patient_send_requested` | `routes/mycarlos_send.py` `list_device_upload_requests` |
| POST | `/api/mycarlos/upload-requests/{request_ref}/decline` | `mycarlos_link_pickup` | `routes/mycarlos_send.py` `decline_upload_request_route` |

### CARLOS-facing internal API (`/internal/carlos`)

| Method | Path | Module | Handler |
|---|---|---|---|
| GET | `/internal/carlos/booking-prompts/choices` | `self_booking` | `internal_routes.py` `internal_list_booking_choices` |
| POST | `/internal/carlos/booking-prompts/{prompt_id}/choice-result` | `self_booking` | `internal_routes.py` `internal_record_booking_choice_result` |
| POST | `/internal/carlos/booking-prompts/{prompt_id}/withdraw` | `clinic_messages` | `internal_routes.py` `internal_withdraw_booking_prompt` |
| GET | `/internal/carlos/contact-reviews` | always on | `internal_routes.py` `internal_list_contact_reviews` |
| POST | `/internal/carlos/contact-reviews/{review_request_id}/decision` | always on | `internal_routes.py` `internal_review_contact_update` |
| GET | `/internal/carlos/email-footer-attempts` | always on | `footer_audit_routes.py` `list_email_footer_attempts` |
| POST | `/internal/carlos/invites/{invite_id}/commit-delivery` | always on | `internal_routes.py` `internal_commit_invite_delivery` |
| POST | `/internal/carlos/invites/{invite_id}/resend` | always on | `internal_routes.py` `internal_resend_invite` |
| POST | `/internal/carlos/invites/{invite_id}/resend/prepare` | always on | `internal_routes.py` `internal_prepare_invite_resend` |
| POST | `/internal/carlos/invites/{invite_id}/revoke` | always on | `internal_routes.py` `internal_revoke_invite` |
| PUT | `/internal/carlos/mycarlos/clinic-keys` | `mycarlos_link_pickup` | `internal_routes.py` `internal_publish_clinic_keys` |
| GET | `/internal/carlos/mycarlos/delivery-events` | `mycarlos_link_pickup` | `routes/mycarlos_mailbox.py` `events` |
| POST | `/internal/carlos/mycarlos/delivery-events/ack` | `mycarlos_link_pickup` | `routes/mycarlos_mailbox.py` `ack` |
| GET | `/internal/carlos/mycarlos/device-approval-codes` | `mycarlos_link_pickup` | `routes/mycarlos_approval.py` `codes` |
| GET | `/internal/carlos/mycarlos/device-approval-requests` | `mycarlos_link_pickup` | `routes/mycarlos_approval.py` `requests` |
| PUT | `/internal/carlos/mycarlos/device-approval-requests/{request_id}/challenge` | `mycarlos_link_pickup` | `routes/mycarlos_approval.py` `challenge` |
| PUT | `/internal/carlos/mycarlos/device-approval-requests/{request_id}/codes/{attempt}/consumed` | `mycarlos_link_pickup` | `routes/mycarlos_approval.py` `consumed` |
| PUT | `/internal/carlos/mycarlos/device-approval-requests/{request_id}/decision` | `mycarlos_link_pickup` | `routes/mycarlos_approval.py` `decision` |
| GET | `/internal/carlos/mycarlos/device-approvals` | `mycarlos_link_pickup` | `routes/mycarlos_approval.py` `approvals` |
| PUT | `/internal/carlos/mycarlos/send/inbox-key-statement` | `mycarlos_link_pickup` | `routes/mycarlos_send.py` `internal_publish_inbox_key_statement` |
| POST | `/internal/carlos/mycarlos/sends/claim` | `mycarlos_link_pickup` | `routes/mycarlos_send_internal.py` `internal_claim_sends` |
| GET | `/internal/carlos/mycarlos/sends/{send_id}/attachments/{attachment}/chunks/{chunk}` | `mycarlos_link_pickup` | `routes/mycarlos_send_internal.py` `internal_send_chunk` |
| GET | `/internal/carlos/mycarlos/sends/{send_id}/envelope` | `mycarlos_link_pickup` | `routes/mycarlos_send_internal.py` `internal_send_envelope` |
| POST | `/internal/carlos/mycarlos/sends/{send_id}/result` | `mycarlos_link_pickup` | `routes/mycarlos_send_internal.py` `internal_send_result` |
| POST | `/internal/carlos/mycarlos/upload-requests/closed` | `mycarlos_link_pickup` | `routes/mycarlos_send_internal.py` `internal_closed_upload_requests` |
| GET | `/internal/carlos/patients/{demographic_no}/booking-eligibility` | `clinic_messages` | `internal_routes.py` `internal_get_booking_eligibility` |
| GET | `/internal/carlos/patients/{demographic_no}/booking-prompts` | `clinic_messages` | `internal_routes.py` `internal_list_booking_prompts` |
| POST | `/internal/carlos/patients/{demographic_no}/booking-prompts` | `clinic_messages` | `internal_routes.py` `internal_create_booking_prompt` |
| GET | `/internal/carlos/patients/{demographic_no}/invites` | always on | `internal_routes.py` `internal_list_invites` |
| POST | `/internal/carlos/patients/{demographic_no}/invites` | always on | `internal_routes.py` `internal_create_invite` |
| POST | `/internal/carlos/patients/{demographic_no}/invites/prepare` | always on | `internal_routes.py` `internal_prepare_invite` |
| POST | `/internal/carlos/patients/{demographic_no}/mycarlos/deliveries` | `mycarlos_link_pickup` | `routes/mycarlos_mailbox.py` `upload` |
| GET | `/internal/carlos/patients/{demographic_no}/mycarlos/device-holds` | `mycarlos_link_pickup` | `routes/mycarlos_mailbox.py` `device_holds` |
| GET | `/internal/carlos/patients/{demographic_no}/mycarlos/devices` | `mycarlos_link_pickup` | `internal_routes.py` `internal_list_mycarlos_devices` |
| POST | `/internal/carlos/patients/{demographic_no}/mycarlos/devices/{device_key_id}/remove` | `mycarlos_link_pickup` | `internal_routes.py` `internal_remove_mycarlos_device` |
| POST | `/internal/carlos/patients/{demographic_no}/payment-confirmations` | `payment_requests` | `routes/payment_requests_internal.py` `internal_report_confirmed_operation` |
| GET | `/internal/carlos/patients/{demographic_no}/payment-requests` | `payment_requests` | `routes/payment_requests_internal.py` `internal_list_payment_requests` |
| POST | `/internal/carlos/patients/{demographic_no}/payment-requests` | `payment_requests` | `routes/payment_requests_internal.py` `internal_create_payment_request` |
| POST | `/internal/carlos/patients/{demographic_no}/payment-settlements` | `payment_requests` | `routes/payment_requests_internal.py` `internal_report_paid_operation` |
| POST | `/internal/carlos/patients/{demographic_no}/payment-withdrawals` | `payment_requests` | `routes/payment_requests_internal.py` `internal_withdraw_operation` |
| GET | `/internal/carlos/patients/{demographic_no}/portal-account` | always on | `internal_routes.py` `internal_get_account_status` |
| POST | `/internal/carlos/patients/{demographic_no}/portal-account/access` | always on | `internal_routes.py` `internal_set_account_access` |
| POST | `/internal/carlos/patients/{demographic_no}/unlock` | always on | `internal_routes.py` `internal_unlock_account` |
| POST | `/internal/carlos/patients/{demographic_no}/system-payment-requests` | `payment_requests` | `routes/payment_requests_internal.py` `internal_job_create_payment_request` |
| POST | `/internal/carlos/patients/{demographic_no}/unlock-secrets` | `document_passwords` | `internal_routes.py` `internal_create_unlock_secret` |
| GET | `/internal/carlos/patients/{demographic_no}/upload-requests` | `patient_send_requested` | `routes/mycarlos_send.py` `internal_list_upload_requests` |
| POST | `/internal/carlos/patients/{demographic_no}/upload-requests` | `patient_send_requested` | `routes/mycarlos_send.py` `internal_create_upload_request` |
| POST | `/internal/carlos/payment-requests/{request_id}/confirm` | `payment_requests` | `routes/payment_requests_internal.py` `internal_confirm_payment_request` |
| POST | `/internal/carlos/payment-requests/{request_id}/paid` | `payment_requests` | `routes/payment_requests_internal.py` `internal_mark_payment_request_paid` |
| POST | `/internal/carlos/payment-requests/{request_id}/withdraw` | `payment_requests` | `routes/payment_requests_internal.py` `internal_withdraw_payment_request` |
| POST | `/internal/carlos/signup-requests/claim` | `self_signup` | `routes/signup_internal.py` `internal_claim_signup_requests` |
| POST | `/internal/carlos/signup-requests/{request_id}/invite/commit-delivery` | `self_signup` | `routes/signup_internal.py` `internal_commit_signup_invite` |
| POST | `/internal/carlos/signup-requests/{request_id}/invite/prepare` | `self_signup` | `routes/signup_internal.py` `internal_prepare_signup_invite` |
| POST | `/internal/carlos/signup-requests/{request_id}/invite/resend` | `self_signup` | `routes/signup_internal.py` `internal_resend_signup_invite` |
| POST | `/internal/carlos/signup-requests/{request_id}/invite/resend/commit-delivery` | `self_signup` | `routes/signup_internal.py` `internal_commit_signup_invite_resend` |
| POST | `/internal/carlos/signup-requests/{request_id}/result` | `self_signup` | `routes/signup_internal.py` `internal_record_signup_result` |
| POST | `/internal/carlos/unlock-secrets/{unlock_secret_id}/publish` | `document_passwords` | `internal_routes.py` `internal_publish_unlock_secret` |
| POST | `/internal/carlos/unlock-secrets/{unlock_secret_id}/revoke` | `document_passwords` | `internal_routes.py` `internal_revoke_unlock_secret` |
| POST | `/internal/carlos/upload-requests/{request_ref}/withdraw` | `mycarlos_link_pickup` | `routes/mycarlos_send.py` `internal_withdraw_upload_request` |

### FHIR read API (`/fhir`)

| Method | Path | Module | Handler |
|---|---|---|---|
| GET | `/fhir/DocumentReference` | `document_passwords` | `routes/fhir.py` `fhir_document_reference_search` |
| GET | `/fhir/DocumentReference/{document_reference_id}` | `document_passwords` | `routes/fhir.py` `fhir_document_reference_read` |
| GET | `/fhir/Organization` | always on | `routes/fhir.py` `fhir_organization_search` |
| GET | `/fhir/Organization/{organization_id}` | always on | `routes/fhir.py` `fhir_organization_read` |
| GET | `/fhir/Patient` | always on | `routes/fhir.py` `fhir_patient_search` |
| GET | `/fhir/Patient/{patient_id}` | always on | `routes/fhir.py` `fhir_patient_read` |
| GET | `/fhir/Practitioner` | always on | `routes/fhir.py` `fhir_practitioner_search` |
| GET | `/fhir/Practitioner/{practitioner_id}` | always on | `routes/fhir.py` `fhir_practitioner_read` |
| GET | `/fhir/metadata` | always on | `routes/fhir.py` `fhir_metadata` |

### Development only

| Method | Path | Module | Handler |
|---|---|---|---|
| GET | `/api/docs` | always on | FastAPI built-in |
| GET | `/api/openapi.json` | always on | FastAPI built-in |
| GET | `/api/redoc` | always on | FastAPI built-in |
| POST | `/dev/admin/accounts/{account_id}/unlock` | always on | `routes/dev_admin.py` `dev_unlock_account` |
| GET | `/dev/admin/invites` | always on | `routes/dev_admin.py` `dev_list_invites` |
| POST | `/dev/admin/invites` | always on | `routes/dev_admin.py` `dev_create_invite` |
| POST | `/dev/admin/invites/{invite_id}/resend` | always on | `routes/dev_admin.py` `dev_resend_invite` |
| POST | `/dev/admin/invites/{invite_id}/revoke` | always on | `routes/dev_admin.py` `dev_revoke_invite` |
| GET | `/docs/oauth2-redirect` | always on | FastAPI built-in |

