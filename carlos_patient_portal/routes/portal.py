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

"""Authenticated patient routes: the dashboard, account settings, and email passwords.

Browser routes here authenticate from the `/portal`-scoped session cookie and answer an invalid
session with a redirect to the sign-in page; the `/api/patient/*` routes authenticate from a
bearer token and answer with JSON. Both surfaces audit every disclosure of a stored passphrase.
"""

import logging
from datetime import timedelta
from typing import Annotated

from fastapi import BackgroundTasks, Depends, FastAPI, HTTPException, Query, Request, status
from fastapi import Path as PathParam
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool
from starlette.responses import Response

from carlos_patient_portal.account_settings import (
    ACCOUNT_SETTINGS_REASON_DELIVERY_UNAVAILABLE,
    CONTACT_UPDATE_OUTCOME_CONFIRMATION_REQUIRED,
    CONTACT_UPDATE_OUTCOME_NO_CHANGE,
    AccountSettingsStepUpError,
    AccountSettingsValidationError,
    ContactUpdateResult,
    PhoneChangeCodeInvalidError,
    PhoneChangeRateLimitedError,
    change_account_password,
    confirm_phone_change,
    lock_account_for_settings,
    record_account_settings_audit_event,
    resend_phone_change_code,
    update_account_contact,
    update_account_mfa_method,
    verify_current_password,
)
from carlos_patient_portal.appearance import (
    Appearance,
    normalize_theme,
    set_appearance_cookies,
)
from carlos_patient_portal.audit import record_audit_event
from carlos_patient_portal.auth import (
    AuthenticatedPortalSession,
    PortalSessionInvalidError,
    idle_remaining_seconds,
    keep_session_alive,
)
from carlos_patient_portal.booking_choices import (
    CHOICE_REFUSED_NOT_AVAILABLE,
    CHOICE_REFUSED_PROMPT_CLOSED,
    CHOICE_REFUSED_SLOT_UNAVAILABLE,
    BookingAccountInactiveError,
    BookingChoiceUnavailableError,
    BookingSlotUnavailableError,
    choose_offered_slot,
    decline_offered_slots,
    record_patient_booking_refusal,
)
from carlos_patient_portal.booking_prompts import (
    BookingPromptNotFoundError,
    find_visible_prompt,
    open_booking_prompt,
)
from carlos_patient_portal.credentials import (
    MAX_PASSWORD_LENGTH,
    MIN_PASSWORD_LENGTH,
    PASSWORD_RULE_ACCOUNT_INFORMATION,
    PASSWORD_RULE_TOO_COMMON,
    PASSWORD_RULE_TOO_LONG,
    PASSWORD_RULE_TOO_SHORT,
    PasswordPolicyError,
)
from carlos_patient_portal.delivery_outbox import (
    enqueue_contact_change_delivery,
    process_one_delivery,
)
from carlos_patient_portal.email_delivery import PortalEmailDeliveryError
from carlos_patient_portal.i18n import portal_text
from carlos_patient_portal.message_search import SEARCH_MAX_LENGTH
from carlos_patient_portal.models import (
    AUDIT_ACTOR_TYPE_PATIENT,
    AUDIT_EVENT_ACCOUNT_CONTACT_UPDATE,
    AUDIT_EVENT_ACCOUNT_EMAIL_CHANGE_REQUEST,
    AUDIT_EVENT_BOOKING_PROMPT_CHOICE,
    AUDIT_EVENT_BOOKING_PROMPT_DECLINE,
    AUDIT_EVENT_UNLOCK_SECRET_LIST,
    AUDIT_EVENT_UNLOCK_SECRET_READ,
    AUDIT_OUTCOME_FAILURE,
    AUDIT_OUTCOME_SUCCESS,
    EMAIL_CHANGE_STATUS_PENDING,
    EMAIL_CHANGE_STATUS_REVOKED,
    UNLOCK_SECRET_TYPE_EMAIL,
    PatientPortalAccount,
)
from carlos_patient_portal.notifications import (
    build_email_change_confirmation_url,
    send_contact_change_notice,
    send_email_change_confirmation,
    send_email_change_requested_notice,
)
from carlos_patient_portal.outbound_messages import sender_locale_kwargs
from carlos_patient_portal.payment_requests import (
    PaymentRequestNotFoundError,
    open_payment_request,
)
from carlos_patient_portal.presenters import (
    normalize_email_password_dashboard_provider,
    normalize_email_password_dashboard_search,
)
from carlos_patient_portal.runtime import (
    MAX_DATABASE_ID,
    MAX_PAGE_OFFSET,
    PortalRuntime,
    RouteDependencies,
    function_scoped_database_dependency,
)
from carlos_patient_portal.schemas import (
    EmailPasswordListResponse,
    EmailPasswordRevealRequest,
    EmailPasswordSecretResponse,
)
from carlos_patient_portal.sms_delivery import PortalSmsDeliveryError
from carlos_patient_portal.unlock_secrets import (
    DEFAULT_UNLOCK_SECRET_LIST_LIMIT,
    MAX_UNLOCK_SECRET_LIST_LIMIT,
    MAX_UNLOCK_SECRET_PROVIDER_FILTER_LENGTH,
    MAX_UNLOCK_SECRET_SEARCH_LENGTH,
    UnlockSecretDecryptionError,
    UnlockSecretNotFoundError,
    UnlockSecretNotPublishedError,
    UnlockSecretRevokedError,
    list_unlock_secrets,
    read_scoped_unlock_secret,
    read_unlock_secret,
)
from carlos_patient_portal.web_support import (
    ACCOUNT_SECTION_CONTACT,
    AUTHENTICATION_REQUIRED_DETAIL,
    CSRF_COOKIE_NAME,
    CSRF_FORM_FIELD,
    MAX_FORM_BODY_BYTES,
    MAX_FORM_FIELD_COUNT,
    PORTAL_LOGOUT_RESPONSES,
    PORTAL_ROOT_PATH,
    PORTAL_SESSION_COOKIE_NAME,
    account_section_notice,
    account_status_location,
    clear_portal_mfa_proof_cookie,
    clear_portal_session_cookie,
    email_password_record_response_payload,
    email_password_secret_response_payload,
    first_form_value,
    first_form_value_or_empty,
    get_urlencoded_form_values,
    is_valid_csrf_submission,
    logout_browser_session_cookie_token,
    parse_optional_email_password_date,
    render_public_auth_template,
    request_locale,
    set_portal_session_cookie,
)

logger = logging.getLogger(__name__)

# The Account page's text for each password rule a new password can fail (#262).
PASSWORD_RULE_MESSAGE_KEYS = {
    PASSWORD_RULE_TOO_SHORT: "account_password_too_short",
    PASSWORD_RULE_TOO_LONG: "account_password_too_long",
    PASSWORD_RULE_TOO_COMMON: "account_password_too_common",
    PASSWORD_RULE_ACCOUNT_INFORMATION: "account_password_account_information",
}
# The lengths those texts name, from the rule itself, so the page cannot state an old limit.
PASSWORD_RULE_MESSAGE_VALUES: dict[str, object] = {
    "min_length": MIN_PASSWORD_LENGTH,
    "max_length": MAX_PASSWORD_LENGTH,
}


def parse_offered_slot_id(value: str) -> int | None:
    """The offered-time row id a radio button submitted, or None for anything else."""
    normalized = value.strip()
    if not normalized.isascii() or not normalized.isdigit() or len(normalized) > 19:
        return None
    parsed = int(normalized)
    return parsed if 0 < parsed <= MAX_DATABASE_ID else None


def verify_unlock_secret_step_up(
    session: Session,
    account: PatientPortalAccount,
    *,
    current_password: str,
    max_failed_password_attempts: int,
) -> PatientPortalAccount:
    """Serialize password failures so concurrent reveal attempts cannot bypass lockout."""
    locked_account = lock_account_for_settings(session, account.id)
    verify_current_password(
        session,
        locked_account,
        current_password=current_password,
        event_type=AUDIT_EVENT_UNLOCK_SECRET_READ,
        max_failed_password_attempts=max_failed_password_attempts,
    )
    return locked_account


def register_patient_email_password_routes(
    app: FastAPI,
    runtime: PortalRuntime,
    route_dependencies: RouteDependencies,
) -> None:
    get_app_database_session = route_dependencies.get_app_database_session
    get_authenticated_portal_session = route_dependencies.get_authenticated_portal_session

    @app.get("/api/patient/email-passwords", response_model=EmailPasswordListResponse)
    def list_patient_email_passwords(
        authenticated_session: Annotated[
            AuthenticatedPortalSession,
            Depends(get_authenticated_portal_session),
        ],
        session: Annotated[Session, function_scoped_database_dependency(get_app_database_session)],
        limit: Annotated[
            int,
            Query(ge=1, le=MAX_UNLOCK_SECRET_LIST_LIMIT),
        ] = DEFAULT_UNLOCK_SECRET_LIST_LIMIT,
        offset: Annotated[int, Query(ge=0, le=MAX_PAGE_OFFSET)] = 0,
    ) -> dict[str, object]:
        account = authenticated_session.account
        records = list_unlock_secrets(
            session,
            clinic_id=account.clinic_id,
            demographic_no=account.demographic_no,
            account_id=account.id,
            secret_type=UNLOCK_SECRET_TYPE_EMAIL,
            limit=limit,
            offset=offset,
        )
        record_audit_event(
            session,
            event_type=AUDIT_EVENT_UNLOCK_SECRET_LIST,
            outcome=AUDIT_OUTCOME_SUCCESS,
            actor_type=AUDIT_ACTOR_TYPE_PATIENT,
            actor=account.username,
            clinic_id=account.clinic_id,
            demographic_no=account.demographic_no,
            account_id=account.id,
        )
        return {
            "items": [email_password_record_response_payload(record) for record in records],
            "limit": limit,
            "offset": offset,
        }

    @app.post(
        "/api/patient/email-passwords/{email_password_id}/reveal",
        response_model=EmailPasswordSecretResponse,
    )
    def retrieve_patient_email_password(
        email_password_id: Annotated[int, PathParam(gt=0, le=MAX_DATABASE_ID)],
        payload: EmailPasswordRevealRequest,
        authenticated_session: Annotated[
            AuthenticatedPortalSession,
            Depends(get_authenticated_portal_session),
        ],
        session: Annotated[Session, function_scoped_database_dependency(get_app_database_session)],
    ) -> Response | dict[str, object]:
        account = authenticated_session.account
        try:
            account = verify_unlock_secret_step_up(
                session,
                account,
                current_password=payload.current_password,
                max_failed_password_attempts=runtime.settings.auth_max_failed_password_attempts,
            )
        except AccountSettingsStepUpError:
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={"detail": "current password could not be verified"},
            )
        try:
            disclosure = read_scoped_unlock_secret(
                session,
                email_password_id,
                clinic_id=account.clinic_id,
                account_id=account.id,
                demographic_no=account.demographic_no,
                audit_account_id=account.id,
                actor_type=AUDIT_ACTOR_TYPE_PATIENT,
                actor=account.username,
                encryption_keys=(
                    runtime.unlock_secret_encryption_keys
                    or {"primary": runtime.unlock_secret_encryption_secret}
                ),
                secret_type=UNLOCK_SECRET_TYPE_EMAIL,
            )
        except (
            UnlockSecretNotFoundError,
            UnlockSecretRevokedError,
            UnlockSecretNotPublishedError,
        ):
            record_audit_event(
                session,
                event_type=AUDIT_EVENT_UNLOCK_SECRET_READ,
                outcome=AUDIT_OUTCOME_FAILURE,
                actor_type=AUDIT_ACTOR_TYPE_PATIENT,
                actor=account.username,
                clinic_id=account.clinic_id,
                demographic_no=account.demographic_no,
                account_id=account.id,
                reason="not_available",
            )
            return JSONResponse(
                status_code=status.HTTP_404_NOT_FOUND,
                content={"detail": "email password not found"},
            )
        except UnlockSecretDecryptionError:
            runtime.operational_metrics.record_failure("unlock_secret_decryption")
            logger.error("Unlock-secret decryption failed")
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={"detail": "email password unavailable"},
            )
        return email_password_secret_response_payload(
            disclosure.unlock_secret,
            passphrase=disclosure.secret,
        )


def register_portal_routes(
    app: FastAPI,
    runtime: PortalRuntime,
    route_dependencies: RouteDependencies,
) -> None:
    settings = runtime.settings
    get_app_database_session = route_dependencies.get_app_database_session
    render_portal_page = route_dependencies.render_portal_page
    get_portal_account_form_values = route_dependencies.get_portal_account_form_values
    get_portal_cookie_session_or_redirect = route_dependencies.get_portal_cookie_session_or_redirect
    render_account_change_error = route_dependencies.render_account_change_error
    csrf_secret = runtime.token_keys.csrf

    async def authenticate_browser_session(
        request: Request,
        session: Session,
    ) -> AuthenticatedPortalSession | RedirectResponse:
        return await run_in_threadpool(get_portal_cookie_session_or_redirect, request, session)

    async def render_async_account_change_error(
        request: Request,
        session: Session,
        *,
        status_code: int,
        message_key: str = "account_change_error",
        message_values: dict[str, object] | None = None,
    ) -> Response:
        return await run_in_threadpool(
            render_account_change_error,
            request,
            session,
            status_code=status_code,
            message_key=message_key,
            message_values=message_values,
        )

    async def render_async_step_up_error(
        request: Request,
        session: Session,
        error: AccountSettingsStepUpError,
    ) -> Response:
        # Only a wrong current password that did not lock the account is named (#262). A revoked
        # session or a locked, disabled or must-reset account keeps the general text, and wrong
        # attempts still count toward the lockout.
        return await render_async_account_change_error(
            request,
            session,
            status_code=status.HTTP_403_FORBIDDEN,
            message_key=(
                "account_current_password_wrong"
                if error.current_password_wrong
                else "account_change_error"
            ),
        )

    @app.get(PORTAL_ROOT_PATH)
    def portal_dashboard(
        request: Request,
        session: Annotated[Session, function_scoped_database_dependency(get_app_database_session)],
    ) -> Response:
        return render_portal_page(request, session, active_module="dashboard")

    @app.get("/portal/account")
    def portal_account(
        request: Request,
        session: Annotated[Session, function_scoped_database_dependency(get_app_database_session)],
        account_status: Annotated[
            str | None,
            Query(alias="status", max_length=32),
        ] = None,
        submitted_section: Annotated[
            str | None,
            Query(alias="section", max_length=32),
        ] = None,
    ) -> Response:
        # Each form's result shows in its own section (#251). Both values only choose among fixed
        # texts and fixed places; an unknown one shows nothing.
        return render_portal_page(
            request,
            session,
            active_module="account",
            account_section_notice=account_section_notice(
                portal_text(request_locale(request)), account_status, submitted_section
            ),
        )

    @app.post("/portal/account/password")
    async def portal_account_password(
        request: Request,
        session: Annotated[Session, function_scoped_database_dependency(get_app_database_session)],
    ) -> Response:
        form_values = await get_portal_account_form_values(
            request,
            csrf_error_detail="password change could not be completed",
        )
        authenticated_session = await authenticate_browser_session(request, session)
        if isinstance(authenticated_session, RedirectResponse):
            return authenticated_session

        new_password = first_form_value_or_empty(form_values, "new_password")
        if new_password != first_form_value_or_empty(
            form_values,
            "new_password_confirmation",
        ):
            return await render_async_account_change_error(
                request,
                session,
                status_code=status.HTTP_400_BAD_REQUEST,
                message_key="account_password_mismatch",
            )
        try:
            replacement_session_token = await run_in_threadpool(
                change_account_password,
                session,
                authenticated_session.account,
                authenticated_session.portal_session,
                current_password=first_form_value_or_empty(form_values, "current_password"),
                new_password=new_password,
                max_failed_password_attempts=settings.auth_max_failed_password_attempts,
                policy=runtime.auth_policy,
                session_token_secret=runtime.token_keys.session,
            )
        except AccountSettingsStepUpError as error:
            return await render_async_step_up_error(request, session, error)
        except PasswordPolicyError as error:
            # The rule that failed, one of those the page lists (#262).
            return await render_async_account_change_error(
                request,
                session,
                status_code=status.HTTP_400_BAD_REQUEST,
                message_key=PASSWORD_RULE_MESSAGE_KEYS.get(error.rule, "account_change_error"),
                message_values=PASSWORD_RULE_MESSAGE_VALUES,
            )
        except (AccountSettingsValidationError, ValueError):
            return await render_async_account_change_error(
                request,
                session,
                status_code=status.HTTP_400_BAD_REQUEST,
            )
        # URLPath.path cannot contain the scheme or authority from the request.
        response = RedirectResponse(
            # nosemgrep: python.fastapi.web.tainted-redirect-fastapi.tainted-redirect-fastapi
            account_status_location(request.url_for("portal_account").path, "password-updated"),
            status_code=status.HTTP_303_SEE_OTHER,
        )
        set_portal_session_cookie(
            response,
            replacement_session_token,
            settings=settings,
        )
        return response

    @app.post("/portal/account/contact")
    async def portal_account_contact(
        request: Request,
        background_tasks: BackgroundTasks,
        session: Annotated[Session, function_scoped_database_dependency(get_app_database_session)],
    ) -> Response:
        form_values = await get_portal_account_form_values(
            request,
            csrf_error_detail="contact update could not be completed",
        )
        authenticated_session = await authenticate_browser_session(request, session)
        if isinstance(authenticated_session, RedirectResponse):
            return authenticated_session

        try:
            contact_update = await run_in_threadpool(
                update_account_contact,
                session,
                authenticated_session.account,
                current_password=first_form_value_or_empty(form_values, "current_password"),
                email=first_form_value_or_empty(form_values, "email"),
                phone_number=first_form_value(form_values, "phone_number"),
                max_failed_password_attempts=settings.auth_max_failed_password_attempts,
                email_change_token_secret=runtime.token_keys.email_change,
                email_change_token_ttl=timedelta(seconds=settings.email_change_token_ttl_seconds),
                phone_change_code_ttl=timedelta(seconds=settings.phone_change_code_ttl_seconds),
            )
        except AccountSettingsStepUpError as error:
            return await render_async_step_up_error(request, session, error)
        except (AccountSettingsValidationError, ValueError):
            return await render_async_account_change_error(
                request,
                session,
                status_code=status.HTTP_400_BAD_REQUEST,
            )
        if contact_update.outcome == CONTACT_UPDATE_OUTCOME_NO_CHANGE:
            return redirect_to_account_status(request, "no-change", section=ACCOUNT_SECTION_CONTACT)
        if contact_update.outcome == CONTACT_UPDATE_OUTCOME_CONFIRMATION_REQUIRED:
            await run_in_threadpool(session.commit)
            return await deliver_email_change_request(
                request,
                session,
                authenticated_session.account,
                contact_update=contact_update,
            )
        return await deliver_contact_change_notices(
            request,
            session,
            authenticated_session.account,
            background_tasks=background_tasks,
            recipients=contact_update.notice_recipients,
        )

    def redirect_to_account_status(
        request: Request, status_key: str, *, section: str | None = None
    ) -> RedirectResponse:
        # The route path is local; status_key and section are selected only by server code. The
        # fragment opens the page at the section that shows the result (#251).
        return RedirectResponse(
            # nosemgrep: python.fastapi.web.tainted-redirect-fastapi.tainted-redirect-fastapi
            account_status_location(request.url_for("portal_account").path, status_key, section),
            status_code=status.HTTP_303_SEE_OTHER,
        )

    async def deliver_contact_change_notices(
        request: Request,
        session: Session,
        account: PatientPortalAccount,
        *,
        background_tasks: BackgroundTasks,
        recipients: tuple[str, ...],
    ) -> Response:
        """Notify every affected address, and make a failed notice durable rather than silent.

        The notice to the address a change moved away from is the only out-of-band alarm a patient
        gets, so a delivery failure has to be visible to them and recorded, not swallowed into an
        unqualified success row.
        """
        if not settings.is_development:
            deliveries = []
            for recipient in recipients:
                delivery = await run_in_threadpool(
                    enqueue_contact_change_delivery,
                    session,
                    account_id=account.id,
                    recipient=recipient,
                    encryption_secret=runtime.outbox_encryption_secret,
                    encryption_key_id=runtime.outbox_active_key_id,
                    locale=request_locale(request),
                )
                deliveries.append(delivery)
            await run_in_threadpool(session.commit)
            for delivery in deliveries:
                background_tasks.add_task(
                    process_one_delivery,
                    runtime.session_factory,
                    email_sender=runtime.email_sender,
                    encryption_secret=runtime.outbox_encryption_secret,
                    encryption_keys=runtime.outbox_encryption_keys,
                    max_attempts=settings.outbox_max_attempts,
                    lease_seconds=settings.outbox_lease_seconds,
                    delivery_id=delivery.id,
                    operational_metrics=runtime.operational_metrics,
                )
            return render_signed_out_contact_change_result(request, notices_delivered=True)

        await run_in_threadpool(session.commit)
        notices_delivered = True
        for recipient in recipients:
            try:
                await run_in_threadpool(
                    send_contact_change_notice,
                    runtime,
                    recipient=recipient,
                    locale=request_locale(request),
                )
            except PortalEmailDeliveryError:
                notices_delivered = False
                runtime.operational_metrics.record_failure("contact_change_delivery")
                logger.error("Contact-change notice delivery failed")
        if notices_delivered:
            return render_signed_out_contact_change_result(request, notices_delivered=True)
        await run_in_threadpool(
            record_account_settings_audit_event,
            session,
            account,
            event_type=AUDIT_EVENT_ACCOUNT_CONTACT_UPDATE,
            outcome=AUDIT_OUTCOME_FAILURE,
            reason=ACCOUNT_SETTINGS_REASON_DELIVERY_UNAVAILABLE,
        )
        await run_in_threadpool(session.commit)
        return render_signed_out_contact_change_result(request, notices_delivered=False)

    def render_signed_out_contact_change_result(
        request: Request,
        *,
        notices_delivered: bool,
    ) -> Response:
        """Finish a contact change on a page that does not require the revoked session.

        Applying a confirmed contact change revokes every bearer session, including the browser
        session that submitted an immediate phone removal or the final phone proof. Redirecting that
        browser back to /portal/account therefore discarded the result message on the next request.
        Render the signed-out result directly and remove the stale cookie from the browser.
        """
        text = portal_text(request_locale(request))
        response = render_public_auth_template(
            request,
            settings=settings,
            csrf_secret=csrf_secret,
            template_name="auth_result.jinja",
            result_heading=text["contact_change_success_heading"],
            result_message=text[
                "contact_change_success" if notices_delivered else "contact_change_notice_failed"
            ],
        )
        clear_portal_session_cookie(response, settings=settings)
        return response

    async def deliver_email_change_request(
        request: Request,
        session: Session,
        account: PatientPortalAccount,
        *,
        contact_update: ContactUpdateResult,
    ) -> Response:
        """Send the confirmation link, and revoke the request if it cannot be delivered.

        A pending request the patient can never confirm is worse than no request: it occupies the
        one-pending-per-account slot and leaves them believing a change is in flight. If the
        confirmation cannot be sent, the request is revoked and the patient is told plainly.
        """
        try:
            if contact_update.confirmation_recipient is not None:
                confirmation_url = build_email_change_confirmation_url(
                    request,
                    settings=settings,
                    confirmation_token=contact_update.confirmation_token or "",
                )
                await run_in_threadpool(
                    send_email_change_confirmation,
                    runtime,
                    recipient=contact_update.confirmation_recipient,
                    confirmation_url=confirmation_url,
                    locale=request_locale(request),
                )
            if contact_update.phone_confirmation_recipient is not None:
                if runtime.sms_sender is None:
                    raise PortalEmailDeliveryError("phone confirmation delivery is not configured")
                await run_in_threadpool(
                    runtime.sms_sender.send_code,
                    recipient=contact_update.phone_confirmation_recipient,
                    code=contact_update.phone_confirmation_code or "",
                    expires_in_seconds=settings.phone_change_code_ttl_seconds,
                    **sender_locale_kwargs(request_locale(request)),
                )
        except (PortalEmailDeliveryError, PortalSmsDeliveryError):
            runtime.operational_metrics.record_failure("email_change_delivery")
            logger.error("Email-change confirmation delivery failed")
            if contact_update.email_change_request is not None:
                await run_in_threadpool(
                    session.refresh,
                    contact_update.email_change_request,
                    with_for_update=True,
                )
                if contact_update.email_change_request.status == EMAIL_CHANGE_STATUS_PENDING:
                    contact_update.email_change_request.status = EMAIL_CHANGE_STATUS_REVOKED
            await run_in_threadpool(
                record_account_settings_audit_event,
                session,
                account,
                event_type=AUDIT_EVENT_ACCOUNT_EMAIL_CHANGE_REQUEST,
                outcome=AUDIT_OUTCOME_FAILURE,
                reason=ACCOUNT_SETTINGS_REASON_DELIVERY_UNAVAILABLE,
            )
            await run_in_threadpool(session.commit)
            failure_status = (
                "phone-confirmation-notice-failed"
                if contact_update.confirmation_recipient is None
                and contact_update.phone_confirmation_recipient is not None
                else "email-confirmation-notice-failed"
            )
            return redirect_to_account_status(request, failure_status)
        # Best-effort: the current address is told a change was requested. Unlike the confirmation
        # itself, failing to send this must not cancel the request the patient just made.
        try:
            await run_in_threadpool(
                send_email_change_requested_notice,
                runtime,
                recipient=account.email,
                locale=request_locale(request),
            )
        except PortalEmailDeliveryError:
            runtime.operational_metrics.record_failure("contact_change_delivery")
            logger.error("Email-change requested notice delivery failed")
        if (
            contact_update.confirmation_recipient is not None
            and contact_update.phone_confirmation_recipient is not None
        ):
            return redirect_to_account_status(request, "contact-confirmation-required")
        if contact_update.phone_confirmation_recipient is not None:
            return redirect_to_account_status(request, "phone-confirmation-required")
        return redirect_to_account_status(request, "email-confirmation-required")

    @app.post("/portal/account/contact/confirm-phone")
    async def portal_account_confirm_phone(
        request: Request,
        background_tasks: BackgroundTasks,
        session: Annotated[Session, function_scoped_database_dependency(get_app_database_session)],
    ) -> Response:
        form_values = await get_portal_account_form_values(
            request,
            csrf_error_detail="phone confirmation could not be completed",
        )
        authenticated_session = await authenticate_browser_session(request, session)
        if isinstance(authenticated_session, RedirectResponse):
            return authenticated_session
        try:
            confirmation = await run_in_threadpool(
                confirm_phone_change,
                session,
                authenticated_session.account,
                code=first_form_value_or_empty(form_values, "phone_confirmation_code"),
                token_secret=runtime.token_keys.email_change,
                max_failed_attempts=settings.phone_change_max_failed_attempts,
                code_ttl=timedelta(seconds=settings.phone_change_code_ttl_seconds),
            )
        except (PhoneChangeCodeInvalidError, ValueError):
            await run_in_threadpool(session.commit)
            return redirect_to_account_status(request, "phone-confirmation-invalid")
        if not confirmation.applied:
            await run_in_threadpool(session.commit)
            return redirect_to_account_status(request, "email-confirmation-required")
        return await deliver_contact_change_notices(
            request,
            session,
            authenticated_session.account,
            background_tasks=background_tasks,
            recipients=confirmation.notice_recipients,
        )

    @app.post("/portal/account/contact/resend-phone")
    async def portal_account_resend_phone(
        request: Request,
        session: Annotated[Session, function_scoped_database_dependency(get_app_database_session)],
    ) -> Response:
        await get_portal_account_form_values(
            request,
            csrf_error_detail="phone confirmation could not be resent",
        )
        authenticated_session = await authenticate_browser_session(request, session)
        if isinstance(authenticated_session, RedirectResponse):
            return authenticated_session
        try:
            code, recipient = await run_in_threadpool(
                resend_phone_change_code,
                session,
                authenticated_session.account,
                token_secret=runtime.token_keys.email_change,
                resend_cooldown=timedelta(seconds=settings.phone_change_resend_cooldown_seconds),
            )
            if runtime.sms_sender is None:
                raise PortalSmsDeliveryError("phone confirmation delivery is not configured")
            await run_in_threadpool(
                runtime.sms_sender.send_code,
                recipient=recipient,
                code=code,
                expires_in_seconds=settings.phone_change_code_ttl_seconds,
                **sender_locale_kwargs(request_locale(request)),
            )
            await run_in_threadpool(session.commit)
        except PhoneChangeRateLimitedError:
            await run_in_threadpool(session.rollback)
            return redirect_to_account_status(request, "phone-confirmation-rate-limited")
        except (PhoneChangeCodeInvalidError, PortalSmsDeliveryError, ValueError):
            # Preserve the last successfully delivered code when a resend fails.
            await run_in_threadpool(session.rollback)
            return redirect_to_account_status(request, "phone-confirmation-invalid")
        return redirect_to_account_status(request, "phone-confirmation-required")

    @app.post("/portal/account/mfa")
    async def portal_account_mfa(
        request: Request,
        session: Annotated[Session, function_scoped_database_dependency(get_app_database_session)],
    ) -> Response:
        form_values = await get_portal_account_form_values(
            request,
            csrf_error_detail="MFA update could not be completed",
        )
        authenticated_session = await authenticate_browser_session(request, session)
        if isinstance(authenticated_session, RedirectResponse):
            return authenticated_session

        try:
            await run_in_threadpool(
                update_account_mfa_method,
                session,
                authenticated_session.account,
                current_password=first_form_value_or_empty(form_values, "current_password"),
                preferred_mfa_method=first_form_value_or_empty(
                    form_values,
                    "preferred_mfa_method",
                ),
                max_failed_password_attempts=runtime.settings.auth_max_failed_password_attempts,
                allow_email_mfa=settings.is_development,
                current_session_id=authenticated_session.portal_session.id,
            )
        except AccountSettingsStepUpError as error:
            return await render_async_step_up_error(request, session, error)
        except (AccountSettingsValidationError, ValueError):
            return await render_async_account_change_error(
                request,
                session,
                status_code=status.HTTP_400_BAD_REQUEST,
            )
        # URLPath.path cannot contain the scheme or authority from the request.
        response = RedirectResponse(
            # nosemgrep: python.fastapi.web.tainted-redirect-fastapi.tainted-redirect-fastapi
            account_status_location(request.url_for("portal_account").path, "mfa-updated"),
            status_code=status.HTTP_303_SEE_OTHER,
        )
        # This browser's proof names the factor it passed, which may no longer be the account's
        # (#191). Without it, the myCarlos page asks for a fresh MFA check before it issues a link
        # code, instead of accepting a check of the old factor.
        clear_portal_mfa_proof_cookie(response, settings=settings)
        return response

    @app.get("/portal/email-passwords")
    def portal_email_passwords(
        request: Request,
        session: Annotated[Session, function_scoped_database_dependency(get_app_database_session)],
        q: Annotated[str | None, Query(max_length=MAX_UNLOCK_SECRET_SEARCH_LENGTH)] = None,
        provider: Annotated[
            str | None,
            Query(max_length=MAX_UNLOCK_SECRET_PROVIDER_FILTER_LENGTH),
        ] = None,
        date_from: Annotated[str | None, Query()] = None,
        date_to: Annotated[str | None, Query()] = None,
        page: Annotated[int, Query(ge=1)] = 1,
    ) -> Response:
        filter_error: str | None = None
        try:
            parsed_date_from = parse_optional_email_password_date(date_from)
            parsed_date_to = parse_optional_email_password_date(date_to)
        except ValueError:
            parsed_date_from = None
            parsed_date_to = None
            filter_error = portal_text(request_locale(request))["date_format_error"]
        try:
            parsed_provider = normalize_email_password_dashboard_provider(provider)
        except ValueError:
            parsed_provider = None
            filter_error = portal_text(request_locale(request))["filter_error"]
        invalid_date_range = (
            parsed_date_from is not None
            and parsed_date_to is not None
            and parsed_date_from > parsed_date_to
        )
        authenticated_session = get_portal_cookie_session_or_redirect(request, session)
        if isinstance(authenticated_session, RedirectResponse):
            return authenticated_session
        # The JSON and FHIR surfaces audit list access; the browser index must too, so
        # "opened/searched the password list" stays distinguishable from "never accessed it".
        # Only whether filters were used is recorded — never the raw query, which can be PHI.
        # This is the route's write: the assembler below stays read-only.
        account = authenticated_session.account
        record_audit_event(
            session,
            event_type=AUDIT_EVENT_UNLOCK_SECRET_LIST,
            outcome=AUDIT_OUTCOME_SUCCESS,
            actor_type=AUDIT_ACTOR_TYPE_PATIENT,
            actor=account.username,
            clinic_id=account.clinic_id,
            demographic_no=account.demographic_no,
            account_id=account.id,
            # Normalised exactly as the assembler does, so a whitespace-only filter is not
            # recorded as a search the patient never actually ran.
            reason=(
                "browser_filtered"
                if any(
                    (
                        normalize_email_password_dashboard_search(q),
                        parsed_provider,
                        parsed_date_from,
                        parsed_date_to,
                    )
                )
                else "browser"
            ),
        )
        session.commit()
        return render_portal_page(
            request,
            session,
            authenticated_session=authenticated_session,
            active_module="email-passwords",
            status_code=(
                status.HTTP_400_BAD_REQUEST
                if filter_error is not None or invalid_date_range
                else status.HTTP_200_OK
            ),
            email_password_search=q,
            email_password_provider=parsed_provider,
            email_password_date_from=parsed_date_from,
            email_password_date_to=parsed_date_to,
            email_password_page=page,
            email_password_filter_error=filter_error,
        )

    @app.post("/portal/email-passwords/{email_password_id}/reveal")
    async def reveal_portal_email_password(
        email_password_id: Annotated[int, PathParam(gt=0, le=MAX_DATABASE_ID)],
        request: Request,
        session: Annotated[Session, function_scoped_database_dependency(get_app_database_session)],
    ) -> Response:
        form_values = await get_portal_account_form_values(
            request,
            csrf_error_detail="email password could not be revealed",
        )
        authenticated_session = await authenticate_browser_session(request, session)
        if isinstance(authenticated_session, RedirectResponse):
            return JSONResponse(
                status_code=status.HTTP_401_UNAUTHORIZED,
                content={"detail": AUTHENTICATION_REQUIRED_DETAIL},
                headers={"Location": authenticated_session.headers["location"]},
            )
        account = authenticated_session.account
        try:
            account = await run_in_threadpool(
                verify_unlock_secret_step_up,
                session,
                account,
                current_password=first_form_value_or_empty(form_values, "current_password"),
                max_failed_password_attempts=runtime.settings.auth_max_failed_password_attempts,
            )
        except AccountSettingsStepUpError:
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={"detail": "current password could not be verified"},
            )
        try:
            passphrase = await run_in_threadpool(
                read_unlock_secret,
                session,
                email_password_id,
                clinic_id=account.clinic_id,
                account_id=account.id,
                demographic_no=account.demographic_no,
                audit_account_id=account.id,
                actor_type=AUDIT_ACTOR_TYPE_PATIENT,
                actor=account.username,
                encryption_keys=(
                    runtime.unlock_secret_encryption_keys
                    or {"primary": runtime.unlock_secret_encryption_secret}
                ),
                secret_type=UNLOCK_SECRET_TYPE_EMAIL,
            )
        except (
            UnlockSecretNotFoundError,
            UnlockSecretRevokedError,
            UnlockSecretNotPublishedError,
        ):
            await run_in_threadpool(
                record_audit_event,
                session,
                event_type=AUDIT_EVENT_UNLOCK_SECRET_READ,
                outcome=AUDIT_OUTCOME_FAILURE,
                actor_type=AUDIT_ACTOR_TYPE_PATIENT,
                actor=account.username,
                clinic_id=account.clinic_id,
                demographic_no=account.demographic_no,
                account_id=account.id,
                reason="not_available",
            )
            return JSONResponse(
                status_code=status.HTTP_404_NOT_FOUND,
                content={"detail": "email password not found"},
            )
        except UnlockSecretDecryptionError:
            runtime.operational_metrics.record_failure("unlock_secret_decryption")
            logger.error("Unlock-secret decryption failed")
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={"detail": "email password unavailable"},
            )
        return JSONResponse(content={"passphrase": passphrase})

    @app.get("/portal/messages")
    def portal_messages(
        request: Request,
        session: Annotated[Session, function_scoped_database_dependency(get_app_database_session)],
        # A filter this list does not offer shows them all; a page past the end, the last page.
        filter: Annotated[str | None, Query(max_length=16)] = None,
        page: Annotated[int, Query(ge=1, le=MAX_DATABASE_ID)] = 1,
        # The words to search the messages for (message_search): limited here and in the box.
        q: Annotated[str | None, Query(max_length=SEARCH_MAX_LENGTH)] = None,
    ) -> Response:
        return render_portal_page(
            request,
            session,
            active_module="messages",
            message_filter=filter,
            message_page=page,
            message_search=q,
        )

    @app.get("/portal/messages/{prompt_id}")
    def portal_message(
        request: Request,
        prompt_id: Annotated[int, PathParam(gt=0, le=MAX_DATABASE_ID)],
        session: Annotated[Session, function_scoped_database_dependency(get_app_database_session)],
    ) -> Response:
        authenticated_session = get_portal_cookie_session_or_redirect(request, session)
        if isinstance(authenticated_session, RedirectResponse):
            return authenticated_session
        # Opening records the first read, which CARLOS lists so staff know the patient saw it.
        # A GET is safe here: the session cookie is SameSite=Strict, so another site cannot open
        # a message in the patient's name. This is the route's write; the assembler stays
        # read-only.
        try:
            prompt = open_booking_prompt(session, prompt_id, account=authenticated_session.account)
        except BookingPromptNotFoundError:
            return render_portal_page(
                request,
                session,
                authenticated_session=authenticated_session,
                active_module="messages",
                message_not_found=True,
                status_code=status.HTTP_404_NOT_FOUND,
            )
        session.commit()
        return render_portal_page(
            request,
            session,
            authenticated_session=authenticated_session,
            active_module="messages",
            selected_message=prompt,
        )

    @app.get("/portal/messages/payment/{payment_request_id}")
    def portal_payment_request(
        request: Request,
        payment_request_id: Annotated[int, PathParam(gt=0, le=MAX_DATABASE_ID)],
        session: Annotated[Session, function_scoped_database_dependency(get_app_database_session)],
    ) -> Response:
        authenticated_session = get_portal_cookie_session_or_redirect(request, session)
        if isinstance(authenticated_session, RedirectResponse):
            return authenticated_session
        # Opening records the first read, as for a booking prompt (a GET is safe for the same
        # reason: the session cookie is SameSite=Strict). The patient can read a request and
        # nothing else: there is no pay button and no post, because the portal takes no payment.
        try:
            payment_request = open_payment_request(
                session, payment_request_id, account=authenticated_session.account
            )
        except PaymentRequestNotFoundError:
            return render_portal_page(
                request,
                session,
                authenticated_session=authenticated_session,
                active_module="messages",
                message_not_found=True,
                status_code=status.HTTP_404_NOT_FOUND,
            )
        session.commit()
        return render_portal_page(
            request,
            session,
            authenticated_session=authenticated_session,
            active_module="messages",
            selected_payment_request=payment_request,
        )

    def render_booking_refusal(
        request: Request,
        session: Session,
        authenticated_session: AuthenticatedPortalSession,
        *,
        prompt_id: int,
        event_type: str,
        reason: str,
        status_code: int,
    ) -> Response:
        """Audit a refused pick or decline and show the prompt as it now is, or a 404."""
        account = authenticated_session.account
        record_patient_booking_refusal(
            session,
            account=account,
            event_type=event_type,
            prompt_id=prompt_id,
            reason=reason,
        )
        if status_code == status.HTTP_303_SEE_OTHER:
            # The account was disabled after authentication. End the browser session here
            # before rendering any of its messages.
            response = RedirectResponse(request.url_for("index").path, status_code=status_code)
            clear_portal_session_cookie(response, settings=settings)
            return response
        prompt = (
            None
            if reason == CHOICE_REFUSED_NOT_AVAILABLE
            else find_visible_prompt(session, prompt_id, account=account)
        )
        if prompt is None:
            # The same page as opening a prompt that is withdrawn, expired, or not theirs.
            return render_portal_page(
                request,
                session,
                authenticated_session=authenticated_session,
                active_module="messages",
                message_not_found=True,
                status_code=status.HTTP_404_NOT_FOUND,
            )
        return render_portal_page(
            request,
            session,
            authenticated_session=authenticated_session,
            active_module="messages",
            selected_message=prompt,
            message_error=portal_text(request_locale(request))["booking_choice_error"],
            status_code=status_code,
        )

    def redirect_to_message(request: Request, prompt_id: int) -> RedirectResponse:
        # URLPath.path cannot contain the scheme or authority from the request.
        return RedirectResponse(
            # nosemgrep: python.fastapi.web.tainted-redirect-fastapi.tainted-redirect-fastapi
            request.url_for("portal_message", prompt_id=prompt_id).path,
            status_code=status.HTTP_303_SEE_OTHER,
        )

    @app.post("/portal/messages/{prompt_id}/choice")
    async def portal_message_choice(
        request: Request,
        prompt_id: Annotated[int, PathParam(gt=0, le=MAX_DATABASE_ID)],
        session: Annotated[Session, function_scoped_database_dependency(get_app_database_session)],
    ) -> Response:
        """Record the patient's pick of one offered time; CARLOS books it when it next polls."""
        form_values = await get_portal_account_form_values(
            request,
            csrf_error_detail="the time could not be chosen",
        )
        authenticated_session = await authenticate_browser_session(request, session)
        if isinstance(authenticated_session, RedirectResponse):
            return authenticated_session
        offered_slot_id = parse_offered_slot_id(first_form_value_or_empty(form_values, "slot"))
        refusal: tuple[str, int] | None = None
        try:
            await run_in_threadpool(
                choose_offered_slot,
                session,
                prompt_id,
                offered_slot_id,
                account=authenticated_session.account,
            )
        except BookingAccountInactiveError:
            refusal = (CHOICE_REFUSED_NOT_AVAILABLE, status.HTTP_303_SEE_OTHER)
        except BookingPromptNotFoundError:
            refusal = (CHOICE_REFUSED_NOT_AVAILABLE, status.HTTP_404_NOT_FOUND)
        except BookingChoiceUnavailableError:
            refusal = (CHOICE_REFUSED_PROMPT_CLOSED, status.HTTP_409_CONFLICT)
        except BookingSlotUnavailableError:
            refusal = (
                CHOICE_REFUSED_SLOT_UNAVAILABLE,
                status.HTTP_409_CONFLICT
                if offered_slot_id is not None
                else status.HTTP_400_BAD_REQUEST,
            )
        if refusal is not None:
            reason, status_code = refusal
            return await run_in_threadpool(
                render_booking_refusal,
                request,
                session,
                authenticated_session,
                prompt_id=prompt_id,
                event_type=AUDIT_EVENT_BOOKING_PROMPT_CHOICE,
                reason=reason,
                status_code=status_code,
            )
        return redirect_to_message(request, prompt_id)

    @app.post("/portal/messages/{prompt_id}/decline")
    async def portal_message_decline(
        request: Request,
        prompt_id: Annotated[int, PathParam(gt=0, le=MAX_DATABASE_ID)],
        session: Annotated[Session, function_scoped_database_dependency(get_app_database_session)],
    ) -> Response:
        """Record that none of the offered times work; the patient is told to contact the clinic."""
        await get_portal_account_form_values(
            request,
            csrf_error_detail="the answer could not be saved",
        )
        authenticated_session = await authenticate_browser_session(request, session)
        if isinstance(authenticated_session, RedirectResponse):
            return authenticated_session
        refusal: tuple[str, int] | None = None
        try:
            await run_in_threadpool(
                decline_offered_slots,
                session,
                prompt_id,
                account=authenticated_session.account,
            )
        except BookingAccountInactiveError:
            refusal = (CHOICE_REFUSED_NOT_AVAILABLE, status.HTTP_303_SEE_OTHER)
        except BookingPromptNotFoundError:
            refusal = (CHOICE_REFUSED_NOT_AVAILABLE, status.HTTP_404_NOT_FOUND)
        except BookingChoiceUnavailableError:
            refusal = (CHOICE_REFUSED_PROMPT_CLOSED, status.HTTP_409_CONFLICT)
        except BookingSlotUnavailableError:
            refusal = (CHOICE_REFUSED_SLOT_UNAVAILABLE, status.HTTP_409_CONFLICT)
        if refusal is not None:
            reason, status_code = refusal
            return await run_in_threadpool(
                render_booking_refusal,
                request,
                session,
                authenticated_session,
                prompt_id=prompt_id,
                event_type=AUDIT_EVENT_BOOKING_PROMPT_DECLINE,
                reason=reason,
                status_code=status_code,
            )
        return redirect_to_message(request, prompt_id)

    @app.get("/portal/help")
    def portal_help(
        request: Request,
        session: Annotated[Session, function_scoped_database_dependency(get_app_database_session)],
    ) -> Response:
        return render_portal_page(request, session, active_module="help")

    @app.get("/portal/preferences")
    def portal_preferences(
        request: Request,
        session: Annotated[Session, function_scoped_database_dependency(get_app_database_session)],
        preferences_status: Annotated[str | None, Query(alias="status", max_length=16)] = None,
    ) -> Response:
        notice = (
            portal_text(request_locale(request)).get("preferences_saved")
            if preferences_status == "saved"
            else None
        )
        return render_portal_page(
            request, session, active_module="preferences", account_notice=notice
        )

    @app.post("/portal/preferences")
    async def portal_save_preferences(
        request: Request,
        session: Annotated[Session, function_scoped_database_dependency(get_app_database_session)],
    ) -> Response:
        """Remember the appearance this browser chose (System, Light, Dark or High contrast).

        Nothing is stored for the account: the choice is one cookie (see appearance.py), so it
        needs no migration and also applies on the sign-in page. A value that is not on the
        allow-list is the default rather than an error: a hand-edited form can only ever get the
        default look.

        Two callers share this route and its CSRF check. The page's script posts each choice as it
        is made and asks for JSON (`Accept: application/json`), so it gets a small answer and the
        page does not reload. Without script the Save button posts the form and gets the redirect
        back to Preferences with the "saved" notice.
        """
        form_values = await get_portal_account_form_values(
            request,
            csrf_error_detail="preferences could not be saved",
        )
        authenticated_session = await authenticate_browser_session(request, session)
        if isinstance(authenticated_session, RedirectResponse):
            return authenticated_session
        appearance = Appearance(theme=normalize_theme(first_form_value(form_values, "theme")))
        if "application/json" in request.headers.get("accept", ""):
            answer = JSONResponse({"theme": appearance.theme})
            answer.headers["Cache-Control"] = "no-store"
            set_appearance_cookies(answer, appearance, secure=not settings.is_development)
            return answer
        response = RedirectResponse(
            # URLPath.path cannot contain the scheme or authority from the request.
            # nosemgrep: python.fastapi.web.tainted-redirect-fastapi.tainted-redirect-fastapi
            f"{request.url_for('portal_preferences').path}?status=saved",
            status_code=status.HTTP_303_SEE_OTHER,
        )
        set_appearance_cookies(response, appearance, secure=not settings.is_development)
        return response

    @app.post("/portal/logout", responses=PORTAL_LOGOUT_RESPONSES)
    async def portal_logout(
        request: Request,
        session: Annotated[Session, function_scoped_database_dependency(get_app_database_session)],
    ) -> Response:
        form_values = await get_urlencoded_form_values(
            request,
            MAX_FORM_BODY_BYTES,
            MAX_FORM_FIELD_COUNT,
        )
        csrf_token = first_form_value(form_values, CSRF_FORM_FIELD)
        csrf_cookie = request.cookies.get(CSRF_COOKIE_NAME)
        if not is_valid_csrf_submission(csrf_token, csrf_cookie, csrf_secret):
            raise HTTPException(status_code=403, detail="logout could not be completed")

        # URLPath.path cannot contain the scheme or authority from the request.
        response = RedirectResponse(
            # nosemgrep: python.fastapi.web.tainted-redirect-fastapi.tainted-redirect-fastapi
            request.url_for("index").path,
            status_code=status.HTTP_303_SEE_OTHER,
        )
        await run_in_threadpool(
            logout_browser_session_cookie_token,
            session,
            clinic_id=runtime.settings.clinic_id,
            session_token=request.cookies.get(PORTAL_SESSION_COOKIE_NAME),
            session_token_secret=runtime.token_keys.session,
            idle_timeout=runtime.auth_policy.session_idle_timeout,
        )
        clear_portal_session_cookie(response, settings=settings)
        return response

    @app.post("/portal/session/keepalive")
    async def portal_session_keepalive(
        request: Request,
        session: Annotated[Session, function_scoped_database_dependency(get_app_database_session)],
    ) -> Response:
        """The signed-in page's keep-alive (#149): any activity on the page restarts the idle clock.

        Same CSRF rule as the other signed-in POSTs. Answers how many seconds are left, as a
        number (never a time), so that the page counts down on its own clock. Only the idle clock
        moves: the session's absolute lifetime never does, and the answer is the smaller of the
        two. A session that is gone, revoked, locked or past its idle limit gets 401 with the
        sign-in address and a cleared cookie, as the other JSON posts do.
        """
        await get_portal_account_form_values(
            request,
            csrf_error_detail="the session could not be extended",
        )
        session_token = request.cookies.get(PORTAL_SESSION_COOKIE_NAME)
        refused = JSONResponse(
            status_code=status.HTTP_401_UNAUTHORIZED,
            content={"detail": AUTHENTICATION_REQUIRED_DETAIL},
            headers={
                "Location": request.url_for("index").path,
                "Cache-Control": "no-store",
            },
        )
        if session_token is None:
            clear_portal_session_cookie(refused, settings=settings)
            return refused
        try:
            authenticated = await run_in_threadpool(
                keep_session_alive,
                session,
                clinic_id=runtime.settings.clinic_id,
                session_token=session_token,
                session_token_secret=runtime.token_keys.session,
                idle_timeout=runtime.auth_policy.session_idle_timeout,
            )
        except (PortalSessionInvalidError, ValueError):
            clear_portal_session_cookie(refused, settings=settings)
            return refused
        return JSONResponse(
            content={
                "remaining_seconds": idle_remaining_seconds(
                    authenticated,
                    idle_timeout=runtime.auth_policy.session_idle_timeout,
                )
            },
            headers={"Cache-Control": "no-store"},
        )
