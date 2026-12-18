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

"""Authentication routes: login, MFA, password reset, email-change confirmation, and logout.

Each route serves two clients from one handler: the server-rendered browser form, which is CSRF
protected and answered with a page, and a JSON bearer client, which is answered with a payload.
Error responses are deliberately uniform across both so a failure reason is not leaked by shape.
"""

import logging
from collections.abc import Callable, Generator
from dataclasses import dataclass
from datetime import timedelta
from typing import Annotated

from fastapi import BackgroundTasks, Depends, FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool
from starlette.responses import Response

from carlos_patient_portal.account_settings import (
    EmailChangeTokenInvalidError,
    confirm_email_change,
)
from carlos_patient_portal.audit import hash_sensitive_reference
from carlos_patient_portal.auth import (
    AccountLockedError,
    AuthenticatedPortalSession,
    AuthPolicy,
    InvalidCredentialsError,
    InvalidMfaCodeError,
    MfaChallengeDelivery,
    MfaChallengeNotFoundError,
    MfaDeliveryUnavailableError,
    MfaRateLimitedError,
    PasswordResetRequiredError,
    PasswordResetTokenInvalidError,
    PortalSessionInvalidError,
    complete_password_reset,
    get_mfa_challenge_delivery_state,
    get_mfa_challenge_for_token,
    is_past,
    logout_patient_session,
    record_password_reset_delivery_outcome,
    request_password_reset,
    resend_mfa_challenge,
    seconds_until,
    start_login,
    verify_mfa_challenge,
)
from carlos_patient_portal.config import Settings
from carlos_patient_portal.delivery_outbox import (
    PasswordResetQueueFullError,
    enqueue_contact_change_delivery,
    enqueue_password_reset_request,
    process_one_delivery,
)
from carlos_patient_portal.email_delivery import PortalEmailDeliveryError
from carlos_patient_portal.i18n import (
    format_clinic_time,
    normalize_locale,
    plural_text,
    portal_text,
)
from carlos_patient_portal.models import (
    AUDIT_OUTCOME_FAILURE,
    AUDIT_OUTCOME_SUCCESS,
    MFA_CHALLENGE_STATUS_VERIFIED,
    MFA_DELIVERY_METHOD_EMAIL,
    MFA_DELIVERY_METHOD_SMS,
    utc_now,
)
from carlos_patient_portal.notifications import (
    build_password_reset_url,
    record_mfa_delivery_and_commit,
    send_contact_change_notice,
    send_mfa_challenge,
    send_password_reset_email,
)
from carlos_patient_portal.runtime import (
    PortalRuntime,
    RouteDependencies,
    function_scoped_database_dependency,
)
from carlos_patient_portal.schemas import (
    LoginResponse,
    LogoutResponse,
    MfaChallengeResponse,
    MfaResendRequest,
    MfaVerifyRequest,
    MfaVerifyResponse,
    PasswordResetCompleteResponse,
    PasswordResetRequestResponse,
    SessionResponse,
)
from carlos_patient_portal.sms_delivery import PortalSmsDeliveryError
from carlos_patient_portal.web_support import (
    ACCOUNT_LOCKED_DETAIL,
    AUTH_LOGOUT_RESPONSES,
    AUTHENTICATION_REQUIRED_DETAIL,
    CSRF_COOKIE_PATH,
    EMAIL_CHANGE_TEMPLATE,
    MFA_DELIVERY_UNAVAILABLE_DETAIL,
    MFA_PENDING_COOKIE_NAME,
    MFA_VERIFICATION_FAILED_DETAIL,
    NOT_FOUND_DETAIL,
    PASSWORD_RESET_COMPLETE_TEMPLATE,
    REQUEST_LOCALE_STATE_ATTRIBUTE,
    BrowserFormValidationError,
    auth_error_response,
    clear_mfa_pending_cookie,
    clear_portal_session_cookie,
    create_csrf_token,
    first_form_value_or_empty,
    get_csrf_urlencoded_form_values,
    get_login_request_from_request,
    get_mfa_resend_request_from_request,
    get_mfa_verify_request_from_request,
    get_password_reset_complete_request_from_request,
    get_password_reset_request_from_request,
    get_request_client_reference,
    is_urlencoded_form_request,
    login_response_payload,
    mfa_challenge_response_payload,
    mfa_template_context,
    password_reset_request_response_payload,
    render_public_auth_template,
    request_locale,
    set_csrf_cookie,
    set_locale_cookie,
    set_mfa_pending_cookie,
    set_portal_mfa_proof_cookie,
    set_portal_session_cookie,
    templates,
)

logger = logging.getLogger(__name__)


def localized_auth_text(request: Request) -> dict[str, str]:
    return portal_text(request_locale(request))


def mfa_rate_limited_message(request: Request, retry_after_seconds: int) -> str:
    """The "code sent recently, try again in N seconds" message, in the plural form N takes."""
    locale = request_locale(request)
    message = plural_text(portal_text(locale), "mfa_rate_limited", retry_after_seconds, locale)
    return message.format(seconds=retry_after_seconds)


@dataclass(frozen=True)
class AuthRouteDependencies:
    """Shared state and shared renderers for the public authentication routes.

    `register_auth_routes` owned login, MFA, reset, email-change confirmation, and session
    reading in one closure. Splitting it per flow keeps each group reviewable on its own; the
    state they genuinely share travels here rather than as implicit closure variables.
    """

    settings: Settings
    get_app_database_session: Callable[..., Generator[Session, None, None]]
    get_authenticated_portal_session: Callable[..., AuthenticatedPortalSession]
    render_index_response: Callable[..., Response]
    csrf_secret: str
    audit_hash_secret: str
    auth_policy: AuthPolicy
    render_locked_page: Callable[..., Response]
    render_password_reset_request: Callable[..., Response]
    render_mfa_page: Callable[..., Response]
    get_browser_mfa_delivery_state: Callable[..., MfaChallengeDelivery | None]


def build_auth_dependencies(
    runtime: PortalRuntime,
    route_dependencies: RouteDependencies,
) -> AuthRouteDependencies:
    """Bind the state and page renderers every authentication flow shares."""
    settings = runtime.settings
    get_app_database_session = route_dependencies.get_app_database_session
    get_authenticated_portal_session = route_dependencies.get_authenticated_portal_session
    render_index_response = route_dependencies.render_index_response
    csrf_secret = runtime.token_keys.csrf
    audit_hash_secret = runtime.audit_hash_secret
    auth_policy = runtime.auth_policy

    def render_locked_page(request: Request) -> Response:
        return render_public_auth_template(
            request,
            settings=settings,
            csrf_secret=csrf_secret,
            template_name="locked.jinja",
            status_code=status.HTTP_423_LOCKED,
        )

    def render_password_reset_request(
        request: Request,
        *,
        status_code: int = status.HTTP_200_OK,
        error_message: str | None = None,
        notice_message: str | None = None,
        form_values: dict[str, str] | None = None,
    ) -> Response:
        return render_public_auth_template(
            request,
            settings=settings,
            csrf_secret=csrf_secret,
            template_name="password_reset_request.jinja",
            status_code=status_code,
            error_message=error_message,
            notice_message=notice_message,
            form_values=form_values,
        )

    def render_mfa_page(
        request: Request,
        delivery: MfaChallengeDelivery,
        *,
        status_code: int = status.HTTP_200_OK,
        error_message: str | None = None,
        notice_message: str | None = None,
        retry_after_seconds: int | None = None,
    ) -> Response:
        csrf_token = create_csrf_token(csrf_secret)
        response = templates.TemplateResponse(
            request=request,
            name="mfa.jinja",
            context=mfa_template_context(
                request,
                settings=settings,
                delivery=delivery,
                csrf_token=csrf_token,
                error_message=error_message,
                notice_message=notice_message,
            ),
            status_code=status_code,
        )
        if retry_after_seconds is not None:
            response.headers["Retry-After"] = str(retry_after_seconds)
        set_csrf_cookie(response, csrf_token, settings=settings, path=CSRF_COOKIE_PATH)
        # The code page is the one place the challenge token is in the browser; keep it for as long
        # as the challenge lives so "Back to sign in" and signing in again can return here (#147).
        set_mfa_pending_cookie(
            response,
            delivery.challenge_token,
            expires_in_seconds=seconds_until(delivery.expires_at, utc_now()),
            settings=settings,
        )
        return response

    def get_browser_mfa_delivery_state(
        session: Session,
        payload: MfaResendRequest | MfaVerifyRequest,
        *,
        preferred_delivery_method: str | None = None,
    ) -> MfaChallengeDelivery | None:
        return get_mfa_challenge_delivery_state(
            session,
            payload.mfa_challenge_token,
            clinic_id=runtime.settings.clinic_id,
            challenge_token_secret=runtime.token_keys.mfa,
            preferred_delivery_method=preferred_delivery_method,
            allow_email=auth_policy.allow_email_mfa,
        )

    return AuthRouteDependencies(
        settings=settings,
        get_app_database_session=get_app_database_session,
        get_authenticated_portal_session=get_authenticated_portal_session,
        render_index_response=render_index_response,
        csrf_secret=csrf_secret,
        audit_hash_secret=audit_hash_secret,
        auth_policy=auth_policy,
        render_locked_page=render_locked_page,
        render_password_reset_request=render_password_reset_request,
        render_mfa_page=render_mfa_page,
        get_browser_mfa_delivery_state=get_browser_mfa_delivery_state,
    )


def register_login_routes(
    app: FastAPI,
    runtime: PortalRuntime,
    deps: AuthRouteDependencies,
) -> None:
    """Password sign-in, browser and JSON."""

    @app.post("/auth/login", response_model=LoginResponse)
    async def login(
        request: Request,
        session: Annotated[
            Session,
            function_scoped_database_dependency(deps.get_app_database_session),
        ],
    ) -> dict[str, object] | Response:
        is_browser_form = is_urlencoded_form_request(request)
        try:
            payload = await get_login_request_from_request(request, deps.csrf_secret)
        except RequestValidationError:
            if not is_browser_form:
                raise
            return deps.render_index_response(
                request,
                status_code=status.HTTP_400_BAD_REQUEST,
                error_message=localized_auth_text(request)["incorrect_username_or_password"],
            )
        client_reference_hash = hash_sensitive_reference(
            deps.audit_hash_secret,
            "login_client",
            get_request_client_reference(request, deps.settings),
        )
        # A browser that left the code page ("Back to sign in") still holds the pending challenge's
        # token in a cookie. It is only an offer: start_login uses it solely when the password is
        # right AND the send cooldown would otherwise refuse the sign-in (#147).
        pending_cookie = (
            (request.cookies.get(MFA_PENDING_COOKIE_NAME) or None) if is_browser_form else None
        )
        try:
            result = await run_in_threadpool(
                start_login,
                session,
                username=payload.username,
                password=payload.password,
                client_reference_hash=client_reference_hash,
                policy=deps.auth_policy,
                session_token_secret=runtime.token_keys.session,
                mfa_challenge_token_secret=runtime.token_keys.mfa,
                mfa_code_secret=runtime.token_keys.mfa,
                clinic_id=deps.settings.clinic_id,
                delivery_method=payload.mfa_delivery_method,
                resume_challenge_token=pending_cookie,
                locale=request_locale(request),
            )
        except InvalidCredentialsError:
            return auth_error_response(
                is_browser_form=is_browser_form,
                request=request,
                render_index_response=deps.render_index_response,
                status_code=status.HTTP_401_UNAUTHORIZED,
                browser_message=localized_auth_text(request)["incorrect_username_or_password"],
                json_content={"detail": "sign-in could not be completed"},
            )
        except AccountLockedError:
            if is_browser_form:
                return deps.render_locked_page(request)
            return auth_error_response(
                is_browser_form=is_browser_form,
                request=request,
                render_index_response=deps.render_index_response,
                status_code=status.HTTP_423_LOCKED,
                browser_message=localized_auth_text(request)["session_locked_details"],
                json_content={"detail": ACCOUNT_LOCKED_DETAIL},
            )
        except PasswordResetRequiredError:
            if is_browser_form:
                return deps.render_password_reset_request(
                    request,
                    status_code=status.HTTP_403_FORBIDDEN,
                    notice_message=localized_auth_text(request)["password_reset_forced"],
                    form_values={"username": payload.username},
                )
            return auth_error_response(
                is_browser_form=is_browser_form,
                request=request,
                render_index_response=deps.render_index_response,
                status_code=status.HTTP_403_FORBIDDEN,
                browser_message=localized_auth_text(request)["password_reset_forced"],
                json_content={"status": "password_reset_required"},
            )
        except MfaDeliveryUnavailableError:
            return auth_error_response(
                is_browser_form=is_browser_form,
                request=request,
                render_index_response=deps.render_index_response,
                status_code=status.HTTP_400_BAD_REQUEST,
                browser_message=localized_auth_text(request)["mfa_delivery_unavailable"],
                json_content={"detail": MFA_DELIVERY_UNAVAILABLE_DETAIL},
            )
        except MfaRateLimitedError as exc:
            refusal = auth_error_response(
                is_browser_form=is_browser_form,
                request=request,
                render_index_response=deps.render_index_response,
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                browser_message=mfa_rate_limited_message(request, exc.retry_after_seconds),
                json_content={"detail": "MFA code was sent recently; try again later"},
                headers={"Retry-After": str(exc.retry_after_seconds)},
            )
            if pending_cookie is not None:
                # The offered challenge could not be resumed (another account's, expired, spent or
                # of the other delivery method): the stale cookie goes, the refusal is as before.
                clear_mfa_pending_cookie(refusal, settings=deps.settings)
            return refusal
        resumed_sent_at = (
            result.mfa_challenge.resumed_sent_at if result.mfa_challenge is not None else None
        )
        if result.mfa_challenge is not None and resumed_sent_at is not None:
            # Back on the code page of the challenge already pending: its audit row (outcome
            # "resumed") is committed, and nothing is sent. Browser forms only: the cookie that
            # makes a resume possible is only read for them.
            await run_in_threadpool(session.commit)
            return deps.render_mfa_page(
                request,
                result.mfa_challenge,
                # In the clinic's time, with its zone as it stood then (#230): the patient reads
                # the clinic's clock, not UTC.
                notice_message=localized_auth_text(request)["mfa_resumed_notice"].format(
                    time=format_clinic_time(resumed_sent_at, deps.settings.clinic_timezone)
                ),
            )
        if result.mfa_challenge is not None:
            await run_in_threadpool(session.commit)
            try:
                await run_in_threadpool(
                    send_mfa_challenge, runtime, result.mfa_challenge, request_locale(request)
                )
            except (PortalEmailDeliveryError, PortalSmsDeliveryError):
                runtime.operational_metrics.record_failure("mfa_delivery")
                await run_in_threadpool(
                    record_mfa_delivery_and_commit,
                    session,
                    delivery=result.mfa_challenge,
                    outcome=AUDIT_OUTCOME_FAILURE,
                )
                return auth_error_response(
                    is_browser_form=is_browser_form,
                    request=request,
                    render_index_response=deps.render_index_response,
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    browser_message=localized_auth_text(request)["verification_delivery_failed"],
                    json_content={"detail": "verification code could not be sent"},
                )
            await run_in_threadpool(
                record_mfa_delivery_and_commit,
                session,
                delivery=result.mfa_challenge,
                outcome=AUDIT_OUTCOME_SUCCESS,
            )
        if is_browser_form and result.mfa_challenge is not None:
            return deps.render_mfa_page(request, result.mfa_challenge)
        if is_browser_form and result.session_token is not None:
            # URLPath.path cannot contain the scheme or authority from the request.
            redirect_response = RedirectResponse(
                # nosemgrep: python.fastapi.web.tainted-redirect-fastapi.tainted-redirect-fastapi
                request.url_for("portal_dashboard").path,
                status_code=status.HTTP_303_SEE_OTHER,
            )
            set_portal_session_cookie(
                redirect_response,
                result.session_token,
                settings=deps.settings,
            )
            return redirect_response
        return login_response_payload(result)


def register_mfa_routes(
    app: FastAPI,
    runtime: PortalRuntime,
    deps: AuthRouteDependencies,
) -> None:
    """MFA challenge resend and verification."""

    @app.post("/auth/mfa/resend", response_model=MfaChallengeResponse)
    async def resend_mfa(
        request: Request,
        session: Annotated[
            Session,
            function_scoped_database_dependency(deps.get_app_database_session),
        ],
    ) -> dict[str, object] | Response:
        is_browser_form = is_urlencoded_form_request(request)
        payload = await get_mfa_resend_request_from_request(request, deps.csrf_secret)
        try:
            delivery = await run_in_threadpool(
                resend_mfa_challenge,
                session,
                clinic_id=runtime.settings.clinic_id,
                challenge_token=payload.mfa_challenge_token,
                delivery_method=payload.mfa_delivery_method,
                policy=deps.auth_policy,
                challenge_token_secret=runtime.token_keys.mfa,
                code_secret=runtime.token_keys.mfa,
            )
        except MfaRateLimitedError as exc:
            if is_browser_form:
                delivery_state = await run_in_threadpool(
                    deps.get_browser_mfa_delivery_state,
                    session,
                    payload,
                    preferred_delivery_method=payload.mfa_delivery_method,
                )
                if delivery_state is not None:
                    return deps.render_mfa_page(
                        request,
                        delivery_state,
                        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                        error_message=mfa_rate_limited_message(request, exc.retry_after_seconds),
                        retry_after_seconds=exc.retry_after_seconds,
                    )
            # A browser whose challenge can no longer be shown gets the sign-in page, not JSON.
            return auth_error_response(
                is_browser_form=is_browser_form,
                request=request,
                render_index_response=deps.render_index_response,
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                browser_message=mfa_rate_limited_message(request, exc.retry_after_seconds),
                json_content={"detail": "MFA code was sent recently; try again later"},
                headers={"Retry-After": str(exc.retry_after_seconds)},
            )
        except (MfaChallengeNotFoundError, ValueError):
            if is_browser_form:
                return deps.render_index_response(
                    request,
                    status_code=status.HTTP_400_BAD_REQUEST,
                    error_message=localized_auth_text(request)["mfa_sign_in_again"],
                )
            return JSONResponse(
                status_code=400,
                content={"detail": MFA_VERIFICATION_FAILED_DETAIL},
            )
        except AccountLockedError:
            if is_browser_form:
                return deps.render_locked_page(request)
            return JSONResponse(
                status_code=status.HTTP_423_LOCKED,
                content={"detail": ACCOUNT_LOCKED_DETAIL},
            )
        except PasswordResetRequiredError:
            if is_browser_form:
                return deps.render_password_reset_request(
                    request,
                    status_code=status.HTTP_403_FORBIDDEN,
                    notice_message=localized_auth_text(request)["password_reset_forced"],
                )
            return JSONResponse(
                status_code=403,
                content={"status": "password_reset_required"},
            )
        except MfaDeliveryUnavailableError:
            if is_browser_form:
                delivery_state = await run_in_threadpool(
                    deps.get_browser_mfa_delivery_state, session, payload
                )
                if delivery_state is not None:
                    return deps.render_mfa_page(
                        request,
                        delivery_state,
                        status_code=status.HTTP_400_BAD_REQUEST,
                        error_message=localized_auth_text(request)["mfa_delivery_unavailable"],
                    )
            return auth_error_response(
                is_browser_form=is_browser_form,
                request=request,
                render_index_response=deps.render_index_response,
                status_code=status.HTTP_400_BAD_REQUEST,
                browser_message=localized_auth_text(request)["mfa_delivery_unavailable"],
                json_content={"detail": MFA_DELIVERY_UNAVAILABLE_DETAIL},
            )
        await run_in_threadpool(session.commit)
        try:
            await run_in_threadpool(send_mfa_challenge, runtime, delivery, request_locale(request))
        except (PortalEmailDeliveryError, PortalSmsDeliveryError):
            runtime.operational_metrics.record_failure("mfa_delivery")
            await run_in_threadpool(
                record_mfa_delivery_and_commit,
                session,
                delivery=delivery,
                outcome=AUDIT_OUTCOME_FAILURE,
            )
            if is_browser_form:
                delivery_state = await run_in_threadpool(
                    deps.get_browser_mfa_delivery_state, session, payload
                )
                if delivery_state is not None:
                    return deps.render_mfa_page(
                        request,
                        delivery_state,
                        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                        error_message=localized_auth_text(request)["verification_delivery_failed"],
                    )
            return auth_error_response(
                is_browser_form=is_browser_form,
                request=request,
                render_index_response=deps.render_index_response,
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                browser_message=localized_auth_text(request)["verification_delivery_failed"],
                json_content={"detail": "verification code could not be sent"},
            )
        await run_in_threadpool(
            record_mfa_delivery_and_commit,
            session,
            delivery=delivery,
            outcome=AUDIT_OUTCOME_SUCCESS,
        )
        if is_browser_form:
            return deps.render_mfa_page(
                request,
                delivery,
                notice_message=localized_auth_text(request)[
                    "mfa_new_code_sent_email"
                    if delivery.delivery_method == MFA_DELIVERY_METHOD_EMAIL
                    else "mfa_new_code_sent_sms"
                ],
            )
        return mfa_challenge_response_payload(delivery)

    @app.post("/auth/mfa/verify", response_model=MfaVerifyResponse)
    async def verify_mfa(
        request: Request,
        session: Annotated[
            Session,
            function_scoped_database_dependency(deps.get_app_database_session),
        ],
    ) -> dict[str, str] | Response:
        is_browser_form = is_urlencoded_form_request(request)
        payload = await get_mfa_verify_request_from_request(request, deps.csrf_secret)
        try:
            session_token = await run_in_threadpool(
                verify_mfa_challenge,
                session,
                clinic_id=runtime.settings.clinic_id,
                challenge_token=payload.mfa_challenge_token,
                code=payload.code,
                policy=deps.auth_policy,
                challenge_token_secret=runtime.token_keys.mfa,
                session_token_secret=runtime.token_keys.session,
                code_secret=runtime.token_keys.mfa,
                locale=request_locale(request),
            )
        except InvalidMfaCodeError:
            if is_browser_form:
                delivery_state = await run_in_threadpool(
                    deps.get_browser_mfa_delivery_state, session, payload
                )
                if delivery_state is not None:
                    return deps.render_mfa_page(
                        request,
                        delivery_state,
                        status_code=status.HTTP_401_UNAUTHORIZED,
                        error_message=localized_auth_text(request)["incorrect_mfa_code"],
                    )
            return auth_error_response(
                is_browser_form=is_browser_form,
                request=request,
                render_index_response=deps.render_index_response,
                status_code=status.HTTP_401_UNAUTHORIZED,
                browser_message=localized_auth_text(request)["mfa_verification_failed"],
                json_content={"detail": MFA_VERIFICATION_FAILED_DETAIL},
            )
        except (MfaChallengeNotFoundError, ValueError):
            return auth_error_response(
                is_browser_form=is_browser_form,
                request=request,
                render_index_response=deps.render_index_response,
                status_code=status.HTTP_400_BAD_REQUEST,
                browser_message=localized_auth_text(request)["mfa_verification_failed"],
                json_content={"detail": MFA_VERIFICATION_FAILED_DETAIL},
            )
        except AccountLockedError:
            if is_browser_form:
                return deps.render_locked_page(request)
            return auth_error_response(
                is_browser_form=is_browser_form,
                request=request,
                render_index_response=deps.render_index_response,
                status_code=status.HTTP_423_LOCKED,
                browser_message=localized_auth_text(request)["session_locked_details"],
                json_content={"detail": ACCOUNT_LOCKED_DETAIL},
            )
        except PasswordResetRequiredError:
            if is_browser_form:
                return deps.render_password_reset_request(
                    request,
                    status_code=status.HTTP_403_FORBIDDEN,
                    notice_message=localized_auth_text(request)["password_reset_forced"],
                )
            return auth_error_response(
                is_browser_form=is_browser_form,
                request=request,
                render_index_response=deps.render_index_response,
                status_code=status.HTTP_403_FORBIDDEN,
                browser_message=localized_auth_text(request)["password_reset_forced"],
                json_content={"status": "password_reset_required"},
            )
        if is_browser_form:
            # URLPath.path cannot contain the scheme or authority from the request.
            redirect_response = RedirectResponse(
                # nosemgrep: python.fastapi.web.tainted-redirect-fastapi.tainted-redirect-fastapi
                request.url_for("portal_dashboard").path,
                status_code=status.HTTP_303_SEE_OTHER,
            )
            set_portal_session_cookie(redirect_response, session_token, settings=deps.settings)
            # The challenge is spent: nothing is left to resume (#147).
            clear_mfa_pending_cookie(redirect_response, settings=deps.settings)
            if deps.settings.mycarlos_delivery_enabled:
                verified_challenge = await run_in_threadpool(
                    get_mfa_challenge_for_token,
                    session,
                    payload.mfa_challenge_token,
                    clinic_id=runtime.settings.clinic_id,
                    challenge_token_secret=runtime.token_keys.mfa,
                )
                if (
                    verified_challenge is not None
                    and verified_challenge.status == MFA_CHALLENGE_STATUS_VERIFIED
                    and (
                        verified_challenge.delivery_method == MFA_DELIVERY_METHOD_SMS
                        or (
                            verified_challenge.delivery_method == MFA_DELIVERY_METHOD_EMAIL
                            and deps.settings.is_development
                        )
                    )
                ):
                    set_portal_mfa_proof_cookie(
                        redirect_response,
                        session_token,
                        delivery_method=verified_challenge.delivery_method,
                        proof_secret=runtime.token_keys.mycarlos_mfa_proof,
                        settings=deps.settings,
                    )
            return redirect_response
        return {"status": "signed_in", "session_token": session_token}

    @app.post("/auth/mfa/language", name="select_mfa_language", include_in_schema=False)
    async def select_mfa_language(
        request: Request,
        session: Annotated[
            Session,
            function_scoped_database_dependency(deps.get_app_database_session),
        ],
    ) -> Response:
        """Show the MFA page in another language without leaving the sign-in.

        The MFA page has no GET route: it answers the sign-in POST, and its challenge token lives
        in the form. The GET language links every other page uses would therefore drop the patient
        out of the sign-in, and a fresh sign-in can run into the "code sent recently" limit. This
        route reads the pending challenge, remembers the language and renders the same page again.
        It sends no code and changes no sign-in state: the lookup is the same read-only one the
        resend route uses to redraw the page after an error. Browser form only, CSRF-checked.
        """
        form_values = await get_csrf_urlencoded_form_values(
            request,
            deps.csrf_secret,
            unsupported_media_type_detail="MFA language change requires a form request body",
        )
        selected_locale = normalize_locale(first_form_value_or_empty(form_values, "locale"))
        if selected_locale is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=NOT_FOUND_DETAIL)
        # This response is already in the new language; the cookie covers the requests after it.
        setattr(request.state, REQUEST_LOCALE_STATE_ATTRIBUTE, selected_locale)
        challenge_token = first_form_value_or_empty(form_values, "mfa_challenge_token").strip()
        delivery_state = None
        if challenge_token:
            delivery_state = await run_in_threadpool(
                get_mfa_challenge_delivery_state,
                session,
                challenge_token,
                clinic_id=runtime.settings.clinic_id,
                challenge_token_secret=runtime.token_keys.mfa,
                allow_email=deps.auth_policy.allow_email_mfa,
            )
        if delivery_state is None or is_past(delivery_state.expires_at, utc_now()):
            response = deps.render_index_response(
                request,
                status_code=status.HTTP_400_BAD_REQUEST,
                error_message=localized_auth_text(request)["mfa_sign_in_again"],
            )
        else:
            response = deps.render_mfa_page(request, delivery_state)
        set_locale_cookie(response, selected_locale, settings=deps.settings)
        return response


def register_password_reset_routes(
    app: FastAPI,
    runtime: PortalRuntime,
    deps: AuthRouteDependencies,
) -> None:
    """Password reset: request, page, and completion."""

    @app.get("/auth/password-reset", name="password_reset_request_page")
    def password_reset_request_page(request: Request) -> Response:
        return deps.render_password_reset_request(request)

    @app.get(
        "/auth/password-reset/complete",
        name="password_reset_complete_page",
    )
    def password_reset_complete_page(request: Request) -> Response:
        return render_public_auth_template(
            request,
            settings=deps.settings,
            csrf_secret=deps.csrf_secret,
            template_name=PASSWORD_RESET_COMPLETE_TEMPLATE,
        )

    @app.post(
        "/auth/password-reset/request",
        response_model=PasswordResetRequestResponse,
        status_code=status.HTTP_202_ACCEPTED,
    )
    async def request_reset(
        request: Request,
        session: Annotated[
            Session,
            function_scoped_database_dependency(deps.get_app_database_session),
        ],
    ) -> dict[str, object] | Response:
        is_browser_form = is_urlencoded_form_request(request)
        try:
            payload = await get_password_reset_request_from_request(request, deps.csrf_secret)
        except (BrowserFormValidationError, RequestValidationError):
            if not is_browser_form:
                raise
            return deps.render_password_reset_request(
                request,
                status_code=status.HTTP_400_BAD_REQUEST,
                error_message=localized_auth_text(request)["password_reset_request_details"],
            )
        client_reference_hash = hash_sensitive_reference(
            deps.audit_hash_secret,
            "password_reset_client",
            get_request_client_reference(request, deps.settings),
        )
        if not deps.settings.is_development:
            public_base_url = deps.settings.public_base_url
            if public_base_url is None:
                # Non-development settings reject this at startup. Keep the invariant local too,
                # because the queued command cannot safely derive a public link from request Host.
                raise PortalEmailDeliveryError("password reset email delivery is not configured")
            try:
                await run_in_threadpool(
                    enqueue_password_reset_request,
                    session,
                    username=payload.username,
                    email=payload.email,
                    client_reference_hash=client_reference_hash,
                    encryption_secret=runtime.outbox_encryption_secret,
                    encryption_key_id=runtime.outbox_active_key_id,
                    max_pending=deps.settings.password_reset_queue_max_pending,
                    locale=request_locale(request),
                )
            except PasswordResetQueueFullError:
                # Release the PostgreSQL transaction-scoped admission lock before constructing
                # the response instead of waiting for dependency teardown to close the session.
                await run_in_threadpool(session.rollback)
                runtime.operational_metrics.record_failure("password_reset_queue_full")
                headers = {
                    "Retry-After": str(deps.settings.password_reset_queue_retry_after_seconds)
                }
                if is_browser_form:
                    response = deps.render_password_reset_request(
                        request,
                        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                        error_message=localized_auth_text(request)[
                            "password_reset_temporarily_unavailable"
                        ],
                    )
                    response.headers.update(headers)
                    return response
                return JSONResponse(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    content={"detail": "password reset is temporarily unavailable"},
                    headers=headers,
                )
            await run_in_threadpool(session.commit)
            # Do not resolve the identity in a response-attached background task. Although Starlette
            # sends the body first, task duration remains observable through connection reuse and
            # worker saturation. The separately deployed durable worker is the only consumer.
            if is_browser_form:
                return deps.render_password_reset_request(
                    request,
                    status_code=status.HTTP_202_ACCEPTED,
                    notice_message=localized_auth_text(request)["password_reset_link_sent"],
                    form_values={
                        "username": payload.username,
                        "email": payload.email,
                    },
                )
            return password_reset_request_response_payload()

        result = await run_in_threadpool(
            request_password_reset,
            session,
            username=payload.username,
            email=payload.email,
            client_reference_hash=client_reference_hash,
            policy=deps.auth_policy,
            reset_token_secret=runtime.token_keys.password_reset,
            clinic_id=deps.settings.clinic_id,
        )
        if result.reset_token is not None and result.recipient is not None:
            reset_url = build_password_reset_url(
                request,
                settings=deps.settings,
                reset_token=result.reset_token,
            )
            # Development delivers inline so a developer sees a delivery failure immediately; the
            # timing signal that leaks does not matter on a disposable database. Every
            # non-development submission returns above after enqueuing the same account-neutral
            # command. The link is never part of the answer (#135): it reaches the patient only
            # by email.
            await run_in_threadpool(session.commit)
            try:
                await run_in_threadpool(
                    send_password_reset_email,
                    runtime,
                    recipient=result.recipient,
                    reset_url=reset_url,
                    locale=request_locale(request),
                )
            except PortalEmailDeliveryError as exc:
                await run_in_threadpool(
                    record_password_reset_delivery_outcome,
                    session,
                    result=result,
                    outcome=AUDIT_OUTCOME_FAILURE,
                )
                await run_in_threadpool(session.commit)
                # SMTP exceptions may contain recipient data; keep this log PHI-safe. The
                # message is a fixed literal and the sole interpolation is the exception
                # class name, so the credential-disclosure rule below has nothing to disclose.
                # nosemgrep: python-logger-credential-disclosure -- logs only type(exc).__name__
                logger.error(  # NOSONAR
                    "Password reset email delivery failed: %s",
                    type(exc).__name__,
                )
            else:
                await run_in_threadpool(
                    record_password_reset_delivery_outcome,
                    session,
                    result=result,
                    outcome=AUDIT_OUTCOME_SUCCESS,
                )
                await run_in_threadpool(session.commit)
        if is_browser_form:
            return deps.render_password_reset_request(
                request,
                status_code=status.HTTP_202_ACCEPTED,
                notice_message=localized_auth_text(request)["password_reset_link_sent"],
                form_values={
                    "username": payload.username,
                    "email": payload.email,
                },
            )
        return password_reset_request_response_payload()

    @app.post("/auth/password-reset/complete", response_model=PasswordResetCompleteResponse)
    async def complete_reset(
        request: Request,
        session: Annotated[
            Session,
            function_scoped_database_dependency(deps.get_app_database_session),
        ],
    ) -> dict[str, str] | Response:
        is_browser_form = is_urlencoded_form_request(request)
        try:
            payload = await get_password_reset_complete_request_from_request(
                request,
                deps.csrf_secret,
            )
        except BrowserFormValidationError as exc:
            if not is_browser_form:
                raise
            error_key = {
                "password_mismatch": "password_mismatch",
                "invalid_password": "password_invalid",
            }.get(str(exc), "password_reset_complete_error")
            return render_public_auth_template(
                request,
                settings=deps.settings,
                csrf_secret=deps.csrf_secret,
                template_name=PASSWORD_RESET_COMPLETE_TEMPLATE,
                status_code=status.HTTP_400_BAD_REQUEST,
                error_message=localized_auth_text(request)[error_key],
                reset_token=exc.safe_form_values.get("reset_token"),
            )
        try:
            account = await run_in_threadpool(
                complete_password_reset,
                session,
                reset_token=payload.reset_token,
                new_password=payload.new_password,
                reset_token_secret=runtime.token_keys.password_reset,
                clinic_id=deps.settings.clinic_id,
            )
        except (PasswordResetTokenInvalidError, ValueError):
            if is_browser_form:
                return render_public_auth_template(
                    request,
                    settings=deps.settings,
                    csrf_secret=deps.csrf_secret,
                    template_name=PASSWORD_RESET_COMPLETE_TEMPLATE,
                    status_code=status.HTTP_400_BAD_REQUEST,
                    error_message=localized_auth_text(request)["password_reset_complete_error"],
                )
            return JSONResponse(
                status_code=400,
                content={"detail": "password reset could not be completed"},
            )
        if is_browser_form:
            return render_public_auth_template(
                request,
                settings=deps.settings,
                csrf_secret=deps.csrf_secret,
                template_name="auth_result.jinja",
                result_heading=localized_auth_text(request)["password_reset_success_heading"],
                result_message=localized_auth_text(request)["password_reset_success"],
            )
        return {"status": "password_reset", "username": account.username}


def register_email_change_routes(
    app: FastAPI,
    runtime: PortalRuntime,
    deps: AuthRouteDependencies,
) -> None:
    """Confirming a portal email change from the new mailbox."""

    @app.get("/auth/email-change/confirm", name="email_change_confirm_page")
    def email_change_confirm_page(request: Request) -> Response:
        return render_public_auth_template(
            request,
            settings=deps.settings,
            csrf_secret=deps.csrf_secret,
            template_name=EMAIL_CHANGE_TEMPLATE,
        )

    @app.post("/auth/email-change/confirm", name="confirm_email_change_submission")
    async def confirm_email_change_submission(
        request: Request,
        background_tasks: BackgroundTasks,
        session: Annotated[
            Session,
            function_scoped_database_dependency(deps.get_app_database_session),
        ],
    ) -> Response:
        """Apply a confirmed contact change.

        Public and unauthenticated by design: the patient may open this link in the mail client on
        another device, where the portal session cookie does not exist. Possession of the one-time
        token, which only the proposed mailbox received, is the proof being checked.
        """
        form_values = await get_csrf_urlencoded_form_values(
            request,
            deps.csrf_secret,
            unsupported_media_type_detail=(
                "email change confirmation requires a form request body"
            ),
        )
        confirmation_token = first_form_value_or_empty(form_values, "reset_token")
        try:
            confirmation = await run_in_threadpool(
                confirm_email_change,
                session,
                confirmation_token=confirmation_token,
                token_secret=runtime.token_keys.email_change,
                clinic_id=deps.settings.clinic_id,
                token_ttl=timedelta(seconds=deps.settings.email_change_token_ttl_seconds),
            )
        except (EmailChangeTokenInvalidError, ValueError):
            # Deliberately one generic outcome: an expired link, a superseded link, a link for a
            # locked account, and a forged token must not be distinguishable from each other.
            return render_public_auth_template(
                request,
                settings=deps.settings,
                csrf_secret=deps.csrf_secret,
                template_name=EMAIL_CHANGE_TEMPLATE,
                status_code=status.HTTP_400_BAD_REQUEST,
                error_message=localized_auth_text(request)["email_change_complete_error"],
            )
        if deps.settings.is_development:
            await run_in_threadpool(session.commit)
            for recipient in confirmation.notice_recipients:
                try:
                    await run_in_threadpool(
                        send_contact_change_notice,
                        runtime,
                        recipient=recipient,
                        locale=request_locale(request),
                    )
                except PortalEmailDeliveryError:
                    runtime.operational_metrics.record_failure("contact_change_delivery")
                    logger.error("Contact-change notice delivery failed")
        else:
            deliveries = []
            for recipient in confirmation.notice_recipients:
                delivery = await run_in_threadpool(
                    enqueue_contact_change_delivery,
                    session,
                    account_id=confirmation.review_request.account_id,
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
                    max_attempts=deps.settings.outbox_max_attempts,
                    lease_seconds=deps.settings.outbox_lease_seconds,
                    delivery_id=delivery.id,
                    operational_metrics=runtime.operational_metrics,
                )
        return render_public_auth_template(
            request,
            settings=deps.settings,
            csrf_secret=deps.csrf_secret,
            template_name="auth_result.jinja",
            result_heading=localized_auth_text(request)["email_change_success_heading"],
            result_message=localized_auth_text(request)[
                "email_change_success"
                if confirmation.applied
                else "email_change_phone_confirmation_pending"
            ],
        )


def register_session_routes(
    app: FastAPI,
    deps: AuthRouteDependencies,
) -> None:
    """Reading the current authenticated session."""

    @app.get("/auth/session", response_model=SessionResponse)
    def read_session(
        authenticated_session: Annotated[
            AuthenticatedPortalSession,
            Depends(deps.get_authenticated_portal_session),
        ],
    ) -> dict[str, object]:
        account = authenticated_session.account
        return {
            "status": "authenticated",
            "username": account.username,
            "clinic_id": account.clinic_id,
            "demographic_no": account.demographic_no,
        }


def register_auth_routes(
    app: FastAPI,
    runtime: PortalRuntime,
    route_dependencies: RouteDependencies,
) -> None:
    """Register the public authentication routes, one registrar per flow."""
    deps = build_auth_dependencies(runtime, route_dependencies)
    register_login_routes(app, runtime, deps)
    register_mfa_routes(app, runtime, deps)
    register_password_reset_routes(app, runtime, deps)
    register_email_change_routes(app, runtime, deps)
    register_session_routes(app, deps)


def register_logout_route(
    app: FastAPI,
    runtime: PortalRuntime,
    route_dependencies: RouteDependencies,
) -> None:
    settings = runtime.settings
    get_app_database_session = route_dependencies.get_app_database_session
    get_authorization_bearer_token = route_dependencies.get_authorization_bearer_token

    @app.post(
        "/auth/logout",
        response_model=LogoutResponse,
        responses=AUTH_LOGOUT_RESPONSES,
    )
    def logout(
        session_token: Annotated[str, Depends(get_authorization_bearer_token)],
        response: Response,
        session: Annotated[Session, function_scoped_database_dependency(get_app_database_session)],
    ) -> dict[str, str]:
        try:
            logout_patient_session(
                session,
                clinic_id=runtime.settings.clinic_id,
                session_token=session_token,
                session_token_secret=runtime.token_keys.session,
                idle_timeout=runtime.auth_policy.session_idle_timeout,
            )
        except (PortalSessionInvalidError, ValueError) as exc:
            # Idle-timeout authentication revokes the session before raising. Preserve that
            # security transition instead of letting dependency teardown roll it back.
            session.commit()
            raise HTTPException(status_code=401, detail=AUTHENTICATION_REQUIRED_DETAIL) from exc
        clear_portal_session_cookie(response, settings=settings)
        clear_mfa_pending_cookie(response, settings=settings)
        return {"status": "logged_out"}
