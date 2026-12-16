# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 CARLOS Contributors. All Rights Reserved.
#
# This program is free software: you can redistribute it and/or modify it under the terms of the
# GNU Affero General Public License as published by the Free Software Foundation, either version 3
# of the License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without
# even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
# Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License along with this program.
# If not, see <https://www.gnu.org/licenses/>.

"""Per-clinic portal modules, and the router gate that makes a module that is off look unknown.

A clinic can turn parts of the portal off (issue #96: "the dumb or gateway mode should be
customizable"). This module holds the two pieces every later step builds on:

- **The inventory.** Every route the portal can register is assigned to one module, or to the
  always-on set, **by handler** (the endpoint's module and function name), never by path prefix:
  several patient-keyed routes do not follow their module's path. `tests/test_module_gate.py`
  fails the build on a route that is not in the inventory, on an inventory entry whose route no
  longer exists, and on a route type the gate was not written for. A route two modules need
  (`SHARED_ROUTE_MODULES`) stays on while either is.
- **The gate.** Each patient-facing route of a module has its `matches(scope)` wrapped: while the
  module is off it answers `Match.NONE`, so Starlette's router does exactly what it does for a path
  that was never registered. The answer is then the unknown path's own answer, by construction:
  no 307 from `redirect_slashes` (the off route never matches the toggled path), no 405 with
  `Allow` (that needs `Match.PARTIAL`), no authentication redirect (the handler and its
  dependencies never run), and the same 404 page, JSON or OperationOutcome from the same
  exception handler. An outer middleware would have had to rebuild that answer by hand.

What this does not do yet: the switches are read through `app.state.module_switch_reader`, which
says "every module on" until the storage step adds the clinic's switches, so nothing changes until
then. The CARLOS-facing `/internal/carlos/...` routes of a module are classified here but not gated:
while a module is switched off by the clinic they answer 409 `module_disabled` from their handlers
(the next step), which CARLOS can tell apart from "not deployed" (the router's 404 for a route the
environment never registered). Navigation (tiles and links to an off module) is also a later step.
"""

import enum
import logging
from collections.abc import Callable, Mapping
from typing import Any

from fastapi import FastAPI
from starlette.routing import BaseRoute, Match, Mount, Route

logger = logging.getLogger(__name__)

PACKAGE = "carlos_patient_portal"
INTERNAL_PATH_PREFIX = "/internal/"
# Where the effective switches are kept for the rest of one request, so every `matches()` call of
# that request (one per route until one matches, the `redirect_slashes` pass, the locale helper)
# sees the same answer, and the reader runs once.
SWITCHES_SCOPE_KEY = "carlos_portal_module_switches"
# Set on a route the gate wraps, to the module it belongs to.
GATED_ROUTE_ATTRIBUTE = "carlos_portal_module"


class PortalModule(enum.StrEnum):
    """A part of the portal a clinic can turn off. See the design note's module table."""

    CLINIC_MESSAGES = "clinic_messages"
    SELF_BOOKING = "self_booking"
    DOCUMENT_PASSWORDS = "document_passwords"
    MYCARLOS_LINK_PICKUP = "mycarlos_link_pickup"
    PATIENT_SEND_REQUESTED = "patient_send_requested"
    PATIENT_SEND_ANY_TIME = "patient_send_any_time"
    SELF_SIGNUP = "self_signup"
    HELP_CONTACT = "help_contact"
    DOCUMENTS_TILE = "documents_tile"
    # Its own module, not part of the messages (Ben, 4 Dec 2026): a clinic can run a billing-only
    # portal, and turning the messages off does not break a payment link already emailed.
    # It shares the messages page and the dashboard's unread count with the booking prompts; each
    # list and count follows its own module (presenters.assemble_messages). The storage step must
    # write this module's value explicitly, set from the messages' value, for a clinic stored
    # before it existed: a module missing from the reader's answer reads as off
    # (effective_switches).
    PAYMENT_REQUESTS = "payment_requests"


ALWAYS_ON = "always_on"

_MESSAGES = PortalModule.CLINIC_MESSAGES
_BOOKING = PortalModule.SELF_BOOKING
_PASSWORDS = PortalModule.DOCUMENT_PASSWORDS
_MYCARLOS = PortalModule.MYCARLOS_LINK_PICKUP
_SIGNUP = PortalModule.SELF_SIGNUP
_HELP = PortalModule.HELP_CONTACT
_PAYMENTS = PortalModule.PAYMENT_REQUESTS

# Every route the portal can register, keyed by `route_key`: "<module under the package>:<handler>".
# PATIENT_SEND_ANY_TIME and DOCUMENTS_TILE own no route yet (no any-time send route exists before
# slice 2 of carlos-portal#282; the Documents tile is presentation only).
ROUTE_MODULES: Mapping[str, str] = {
    # Development only (FastAPI's own docs, never registered outside development) and the assets.
    "fastapi.applications:openapi": ALWAYS_ON,
    "fastapi.applications:swagger_ui_html": ALWAYS_ON,
    "fastapi.applications:swagger_ui_redirect": ALWAYS_ON,
    "fastapi.applications:redoc_html": ALWAYS_ON,
    "mount:/static": ALWAYS_ON,
    # Public pages, health and metrics.
    "routes.public:index": ALWAYS_ON,
    "routes.public:select_locale": ALWAYS_ON,
    "routes.public:health": ALWAYS_ON,
    "routes.public:database_health": ALWAYS_ON,
    "routes.public:readiness": ALWAYS_ON,
    "routes.public:operational_metrics": ALWAYS_ON,
    # Sign-in, MFA, password reset, email change, the session, logout: never behind a module.
    "routes.auth:login": ALWAYS_ON,
    "routes.auth:resend_mfa": ALWAYS_ON,
    "routes.auth:verify_mfa": ALWAYS_ON,
    "routes.auth:select_mfa_language": ALWAYS_ON,
    "routes.auth:password_reset_request_page": ALWAYS_ON,
    "routes.auth:password_reset_complete_page": ALWAYS_ON,
    "routes.auth:request_reset": ALWAYS_ON,
    "routes.auth:complete_reset": ALWAYS_ON,
    "routes.auth:email_change_confirm_page": ALWAYS_ON,
    "routes.auth:confirm_email_change_submission": ALWAYS_ON,
    "routes.auth:read_session": ALWAYS_ON,
    "routes.auth:logout": ALWAYS_ON,
    # FHIR: the patient's own profile stays on (D6); DocumentReference reads the email unlock
    # secret, so it belongs to the document passwords.
    "routes.fhir:fhir_metadata": ALWAYS_ON,
    "routes.fhir:fhir_patient_search": ALWAYS_ON,
    "routes.fhir:fhir_patient_read": ALWAYS_ON,
    "routes.fhir:fhir_organization_search": ALWAYS_ON,
    "routes.fhir:fhir_organization_read": ALWAYS_ON,
    "routes.fhir:fhir_practitioner_search": ALWAYS_ON,
    "routes.fhir:fhir_practitioner_read": ALWAYS_ON,
    "routes.fhir:fhir_document_reference_search": _PASSWORDS,
    "routes.fhir:fhir_document_reference_read": _PASSWORDS,
    # The signed-in portal.
    "routes.portal:portal_dashboard": ALWAYS_ON,
    "routes.portal:portal_account": ALWAYS_ON,
    "routes.portal:portal_account_password": ALWAYS_ON,
    "routes.portal:portal_account_contact": ALWAYS_ON,
    "routes.portal:portal_account_confirm_phone": ALWAYS_ON,
    "routes.portal:portal_account_resend_phone": ALWAYS_ON,
    "routes.portal:portal_account_mfa": ALWAYS_ON,
    "routes.portal:portal_preferences": ALWAYS_ON,
    "routes.portal:portal_save_preferences": ALWAYS_ON,
    "routes.portal:portal_logout": ALWAYS_ON,
    "routes.portal:portal_session_keepalive": ALWAYS_ON,
    "routes.portal:portal_email_passwords": _PASSWORDS,
    "routes.portal:reveal_portal_email_password": _PASSWORDS,
    "routes.portal:list_patient_email_passwords": _PASSWORDS,
    "routes.portal:retrieve_patient_email_password": _PASSWORDS,
    "routes.portal:portal_messages": _MESSAGES,
    "routes.portal:portal_message": _MESSAGES,
    "routes.portal:portal_payment_request": _PAYMENTS,
    "routes.portal:portal_message_choice": _BOOKING,
    "routes.portal:portal_message_decline": _BOOKING,
    "routes.portal:portal_help": _HELP,
    # Activation of an invited account.
    "routes.activation:activation_page": ALWAYS_ON,
    "routes.activation:activate_invite": ALWAYS_ON,
    # Self sign-up.
    "routes.signup:sign_up_page": _SIGNUP,
    "routes.signup:submit_sign_up": _SIGNUP,
    "routes.signup_internal:internal_claim_signup_requests": _SIGNUP,
    "routes.signup_internal:internal_record_signup_result": _SIGNUP,
    "routes.signup_internal:internal_prepare_signup_invite": _SIGNUP,
    "routes.signup_internal:internal_commit_signup_invite": _SIGNUP,
    "routes.signup_internal:internal_resend_signup_invite": _SIGNUP,
    "routes.signup_internal:internal_commit_signup_invite_resend": _SIGNUP,
    # Development only (never registered outside development).
    "routes.dev_admin:dev_create_invite": ALWAYS_ON,
    "routes.dev_admin:dev_list_invites": ALWAYS_ON,
    "routes.dev_admin:dev_resend_invite": ALWAYS_ON,
    "routes.dev_admin:dev_revoke_invite": ALWAYS_ON,
    "routes.dev_admin:dev_unlock_account": ALWAYS_ON,
    # CARLOS-facing: invites, the account and its contact review stay on.
    "internal_routes:internal_prepare_invite": ALWAYS_ON,
    "internal_routes:internal_prepare_invite_resend": ALWAYS_ON,
    "internal_routes:internal_commit_invite_delivery": ALWAYS_ON,
    "internal_routes:internal_create_invite": ALWAYS_ON,
    "internal_routes:internal_list_invites": ALWAYS_ON,
    "internal_routes:internal_resend_invite": ALWAYS_ON,
    "internal_routes:internal_revoke_invite": ALWAYS_ON,
    "internal_routes:internal_unlock_account": ALWAYS_ON,
    "internal_routes:internal_get_account_status": ALWAYS_ON,
    "internal_routes:internal_set_account_access": ALWAYS_ON,
    "internal_routes:internal_list_contact_reviews": ALWAYS_ON,
    "internal_routes:internal_review_contact_update": ALWAYS_ON,
    # The staff read of the email footer audit: it covers mail sent for every module, so turning
    # one module off must not hide the record of what was already sent.
    "footer_audit_routes:list_email_footer_attempts": ALWAYS_ON,
    "internal_routes:internal_create_unlock_secret": _PASSWORDS,
    "internal_routes:internal_publish_unlock_secret": _PASSWORDS,
    "internal_routes:internal_revoke_unlock_secret": _PASSWORDS,
    # With messages on and booking off, CARLOS must still be able to send a plain prompt, so the
    # eligibility check belongs to the messages, not to booking.
    "internal_routes:internal_get_booking_eligibility": _MESSAGES,
    "internal_routes:internal_create_booking_prompt": _MESSAGES,
    "internal_routes:internal_list_booking_prompts": _MESSAGES,
    "internal_routes:internal_withdraw_booking_prompt": _MESSAGES,
    "internal_routes:internal_list_booking_choices": _BOOKING,
    "internal_routes:internal_record_booking_choice_result": _BOOKING,
    "routes.payment_requests_internal:internal_create_payment_request": _PAYMENTS,
    "routes.payment_requests_internal:internal_list_payment_requests": _PAYMENTS,
    "routes.payment_requests_internal:internal_withdraw_payment_request": _PAYMENTS,
    "routes.payment_requests_internal:internal_confirm_payment_request": _PAYMENTS,
    "routes.payment_requests_internal:internal_mark_payment_request_paid": _PAYMENTS,
    "routes.payment_requests_internal:internal_report_paid_operation": _PAYMENTS,
    "routes.payment_requests_internal:internal_report_confirmed_operation": _PAYMENTS,
    "routes.payment_requests_internal:internal_withdraw_operation": _PAYMENTS,
    "routes.payment_requests_internal:internal_job_create_payment_request": _PAYMENTS,
    # myCarlos linking and pickup, including the routes outside its path prefixes.
    "internal_routes:internal_publish_clinic_keys": _MYCARLOS,
    "internal_routes:internal_list_mycarlos_devices": _MYCARLOS,
    "internal_routes:internal_remove_mycarlos_device": _MYCARLOS,
    "routes.mycarlos:link_mycarlos_device": _MYCARLOS,
    "routes.mycarlos:remove_mycarlos_device": _MYCARLOS,
    "routes.mycarlos:recover_mycarlos_link": _MYCARLOS,
    "routes.mycarlos:refresh_mycarlos_clinic_keys": _MYCARLOS,
    "routes.mycarlos_portal:linking_page": _MYCARLOS,
    "routes.mycarlos_portal:linking_code": _MYCARLOS,
    "routes.mycarlos_portal:linking_mfa": _MYCARLOS,
    "routes.mycarlos_portal:removal_confirmation": _MYCARLOS,
    "routes.mycarlos_portal:remove_linked_device": _MYCARLOS,
    # Sending to the clinic (mycarlos-send/1). The capabilities stay with the link: they say what
    # each send switch allows, both false included. Upload requests belong to the requested
    # switch; its staff create answers 409 module_disabled from the handler while it is off.
    "routes.mycarlos_send:send_capabilities": _MYCARLOS,
    "routes.mycarlos_send:list_device_upload_requests": PortalModule.PATIENT_SEND_REQUESTED,
    "routes.mycarlos_send:internal_create_upload_request": PortalModule.PATIENT_SEND_REQUESTED,
    "routes.mycarlos_send:internal_list_upload_requests": PortalModule.PATIENT_SEND_REQUESTED,
    "routes.mycarlos_send:internal_publish_inbox_key_statement": _MYCARLOS,
    # The sends themselves (slice 1c) stay with the link: a send names a request (the requested
    # switch, checked in the store, so a closed switch is the one closed-window 404) or none (the
    # any-time switch, 422 request_required while off). Neither switch may hide the routes, or a
    # send already uploading could not complete or be collected.
    "routes.mycarlos_send:create_send_route": _MYCARLOS,
    "routes.mycarlos_send:put_envelope": _MYCARLOS,
    "routes.mycarlos_send:put_chunk": _MYCARLOS,
    "routes.mycarlos_send:get_send": _MYCARLOS,
    "routes.mycarlos_send:complete_send_route": _MYCARLOS,
    "routes.mycarlos_send:cancel_send_route": _MYCARLOS,
    "routes.mycarlos_send_internal:internal_claim_sends": _MYCARLOS,
    "routes.mycarlos_send_internal:internal_send_envelope": _MYCARLOS,
    "routes.mycarlos_send_internal:internal_send_chunk": _MYCARLOS,
    "routes.mycarlos_send_internal:internal_send_result": _MYCARLOS,
    # Closing a request without a send (slice 2). The decline checks the requested switch in the
    # store (off, it is the one closed-window 404, as a send naming a request is). A withdrawal
    # and the closed-requests read stay open with the switch off: requests made while it was on
    # still close, and CARLOS must hear of it.
    "routes.mycarlos_send:decline_upload_request_route": _MYCARLOS,
    "routes.mycarlos_send:internal_withdraw_upload_request": _MYCARLOS,
    "routes.mycarlos_send_internal:internal_closed_upload_requests": _MYCARLOS,
    "routes.mycarlos_mailbox:upload": _MYCARLOS,
    "routes.mycarlos_mailbox:events": _MYCARLOS,
    "routes.mycarlos_mailbox:ack": _MYCARLOS,
    "routes.mycarlos_mailbox:deliveries": _MYCARLOS,
    "routes.mycarlos_mailbox:download": _MYCARLOS,
    "routes.mycarlos_mailbox:receipt": _MYCARLOS,
    "routes.mycarlos_mailbox:anchors": _MYCARLOS,
    "routes.mycarlos_mailbox:device_holds": _MYCARLOS,
    "routes.mycarlos_approval:requests": _MYCARLOS,
    "routes.mycarlos_approval:approvals": _MYCARLOS,
    "routes.mycarlos_approval:codes": _MYCARLOS,
    "routes.mycarlos_approval:consumed": _MYCARLOS,
    "routes.mycarlos_approval:challenge": _MYCARLOS,
    "routes.mycarlos_approval:decision": _MYCARLOS,
    "routes.mycarlos_approval:candidate": _MYCARLOS,
    "routes.mycarlos_approval:status": _MYCARLOS,
    "routes.mycarlos_approval:versions": _MYCARLOS,
    "routes.mycarlos_approval:approver_list": _MYCARLOS,
    "routes.mycarlos_approval:approve": _MYCARLOS,
    "routes.mycarlos_approval:submit": _MYCARLOS,
    "routes.mycarlos_availability:list_subscriptions": _MYCARLOS,
    "routes.mycarlos_availability:enroll_subscription": _MYCARLOS,
    "routes.mycarlos_availability:revoke_subscription": _MYCARLOS,
    "routes.mycarlos_availability:acknowledge_device_revocation": _MYCARLOS,
    "routes.mycarlos_availability:bind_push_handle": _MYCARLOS,
    "routes.mycarlos_availability:register_waiting_key": _MYCARLOS,
    "routes.mycarlos_availability:revoke_waiting_key": _MYCARLOS,
    "routes.mycarlos_availability:anything_waiting": _MYCARLOS,
    "routes.mycarlos_availability:give_up_waiting_key": _MYCARLOS,
}

# A route another module needs too stays on while any of them is: the messages page lists the
# payment requests as well, and a billing-only portal links to it (the dashboard's Messages tile,
# with its unread count, and the payment page's way back). Its own module is still the one in
# ROUTE_MODULES; a single message's page stays with the clinic messages.
SHARED_ROUTE_MODULES: Mapping[str, tuple[str, ...]] = {
    "routes.portal:portal_messages": (_PAYMENTS,),
}

ModuleSwitchReader = Callable[[], Mapping[str, bool]]


def all_modules_on() -> Mapping[str, bool]:
    """Today's behaviour: every module on. The reader until the clinic's switches are stored.

    Except "patients may send at any time": unlike every other module, its switch with no
    stored value is off (mycarlos-send.md, "Two clinic switches"), and a clinic turns it on only
    by choosing to. No route belongs to it yet; the send capabilities report it."""
    switches = dict.fromkeys(PortalModule, True)
    switches[PortalModule.PATIENT_SEND_ANY_TIME] = False
    return switches


def route_key(route: BaseRoute) -> str:
    """The inventory key of a route: its handler's module (under the package) and name."""
    if isinstance(route, Mount):
        return f"mount:{route.path}"
    endpoint = getattr(route, "endpoint", None)
    module = getattr(endpoint, "__module__", "?").removeprefix(PACKAGE + ".")
    return f"{module}:{getattr(endpoint, '__name__', '?')}"


def is_gated(module: str, route: BaseRoute) -> bool:
    """Whether the gate answers for this route: a module's patient- and device-facing routes.

    The CARLOS-facing internal routes are left to their handlers' `module_disabled` answer."""
    return module != ALWAYS_ON and not getattr(route, "path", "").startswith(INTERNAL_PATH_PREFIX)


def effective_switches(app: FastAPI, scope: dict[str, Any]) -> Mapping[str, bool]:
    """The switches for this request: read once, then kept on the scope for the rest of it.

    Never raises: `matches()` runs before any handler, and an error there would be a 500 that an
    unknown path never gives. A reader that fails, or answers something other than a bool for a
    module, turns every module off for this request (fail closed) and is logged once."""
    state = scope.setdefault("state", {})
    cached = state.get(SWITCHES_SCOPE_KEY)
    if cached is not None:
        return cached
    try:
        answer = app.state.module_switch_reader()
        switches = {}
        for module in PortalModule:
            value = answer.get(module, False)
            if not isinstance(value, bool):
                raise TypeError(f"switch {module} is not a bool")
            switches[module] = value
    except Exception:
        logger.exception(
            "Portal module switches could not be read; every module is off for this request"
        )
        switches = dict.fromkeys(PortalModule, False)
    state[SWITCHES_SCOPE_KEY] = switches
    return switches


def serving_modules(key: str, module: str) -> tuple[str, ...]:
    """The modules that keep a route on: its own module, plus any it is shared with."""
    return (module, *SHARED_ROUTE_MODULES.get(key, ()))


def _gate(app: FastAPI, route: BaseRoute, module: str) -> None:
    ungated = route.matches
    serving = serving_modules(route_key(route), module)

    def matches(scope: dict[str, Any]) -> tuple[Match, dict[str, Any]]:
        served = scope.get("type") in ("http", "websocket")
        if served:
            switches = effective_switches(app, scope)
            if not any(switches[each] for each in serving):
                return Match.NONE, {}
        return ungated(scope)

    # An instance attribute: the router calls `route.matches(scope)`, so it finds this one.
    route.matches = matches  # type: ignore[method-assign]
    setattr(route, GATED_ROUTE_ATTRIBUTE, module)


def install_module_gate(app: FastAPI) -> None:
    """Gate every module route the app has registered. Call it after the last route is added:
    `include_router` copies routes into new objects, so a route wrapped before an include would be
    replaced by an ungated copy. A route missing from the inventory is left alone here (always
    reachable); the inventory test fails the build on it instead."""
    if not hasattr(app.state, "module_switch_reader"):
        app.state.module_switch_reader = all_modules_on
    for route in app.router.routes:
        if not isinstance(route, (Route, Mount)):
            continue
        module = ROUTE_MODULES.get(route_key(route))
        if module is not None and is_gated(module, route):
            _gate(app, route, module)
