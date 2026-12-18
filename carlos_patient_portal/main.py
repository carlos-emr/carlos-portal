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

"""Application factory and composition root for the CARLOS patient portal.

Builds the runtime (settings, engine, derived token keys, rate limiters, senders), installs the
exception handlers and security middleware, and registers the route modules under `routes/`.
Request handling itself lives in those modules; shared HTTP plumbing lives in `web_support.py`
and outbound delivery in `notifications.py`.
"""

import json
import logging
import re
from collections.abc import AsyncGenerator, Awaitable, Callable, Generator, Mapping
from contextlib import asynccontextmanager
from datetime import UTC, date, datetime, timedelta
from secrets import token_urlsafe
from time import monotonic
from typing import Annotated

import anyio
from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import Engine
from sqlalchemy.exc import OperationalError, SQLAlchemyError
from sqlalchemy.orm import Session
from starlette._utils import get_route_path
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.responses import Response
from starlette.types import Scope

from carlos_patient_portal.accounts import ActivationRateLimit
from carlos_patient_portal.audit import hash_sensitive_reference, record_audit_event
from carlos_patient_portal.audit_budget import (
    AUDIT_REASON_AUTHENTICATION_FAILED_SUPPRESSED,
    AuditFailureBudget,
)
from carlos_patient_portal.auth import (
    AuthenticatedPortalSession,
    PasswordHashUnusableError,
    PortalSessionInvalidError,
    authenticate_session_token,
)
from carlos_patient_portal.body_limit import BodyLimitMiddleware
from carlos_patient_portal.booking_prompts import count_unread_prompts_for_account
from carlos_patient_portal.config import (
    DEFAULT_AUDIT_RETENTION_DAYS,
    Settings,
    get_settings,
)
from carlos_patient_portal.credentials import configure_password_hashing
from carlos_patient_portal.database import (
    create_portal_engine,
    create_session_factory,
)
from carlos_patient_portal.email_delivery import PortalEmailSender, build_portal_email_sender
from carlos_patient_portal.i18n import portal_text
from carlos_patient_portal.internal_routes import (
    register_carlos_internal_routes,
    register_internal_failure_audit,
)
from carlos_patient_portal.invites import normalize_staff_actor
from carlos_patient_portal.models import (
    AUDIT_ACTOR_TYPE_PATIENT,
    AUDIT_ACTOR_TYPE_SYSTEM,
    AUDIT_EVENT_FHIR_SEARCH,
    AUDIT_EVENT_LOGIN,
    AUDIT_EVENT_RETENTION_POLICY_OVERRIDE,
    AUDIT_OUTCOME_FAILURE,
    AUDIT_OUTCOME_SUCCESS,
    PatientPortalBookingPrompt,
    PatientPortalPaymentRequest,
)
from carlos_patient_portal.modules import PortalModule, effective_switches, install_module_gate
from carlos_patient_portal.mycarlos_apns_wiring import HttpClient, availability_dispatch_for
from carlos_patient_portal.mycarlos_waiting import count_waiting_for_account, has_active_device
from carlos_patient_portal.payment_requests import count_unread_requests_for_account
from carlos_patient_portal.presenters import (
    assemble_email_password_dashboard,
    assemble_messages,
    assemble_mycarlos_devices,
    assemble_phone_confirmation,
)
from carlos_patient_portal.routes.activation import register_activation_routes
from carlos_patient_portal.routes.auth import register_auth_routes, register_logout_route
from carlos_patient_portal.routes.dev_admin import register_dev_admin_routes
from carlos_patient_portal.routes.fhir import register_fhir_routes
from carlos_patient_portal.routes.mycarlos import register_mycarlos_device_routes
from carlos_patient_portal.routes.mycarlos_portal import register_mycarlos_portal_routes
from carlos_patient_portal.routes.portal import (
    register_patient_email_password_routes,
    register_portal_routes,
)
from carlos_patient_portal.routes.public import register_public_routes
from carlos_patient_portal.routes.signup import register_signup_routes
from carlos_patient_portal.runtime import (
    CLIENT_NETWORK_BUDGET_FACTOR,
    FhirApiError,
    InMemoryRateLimiter,
    PortalOperationalMetrics,
    PortalRuntime,
    RouteDependencies,
    auth_policy_from_settings,
    function_scoped_database_dependency,
)
from carlos_patient_portal.sms_delivery import PortalSmsSender, build_portal_sms_sender
from carlos_patient_portal.token_keys import PortalTokenKeys
from carlos_patient_portal.unlock_secrets import load_unlock_secret_words
from carlos_patient_portal.view_models import (
    DocumentsTileViewModel,
    EmailPasswordDashboardViewModel,
    MessagesViewModel,
    MyCarlosViewModel,
)
from carlos_patient_portal.web_support import (
    AUTHENTICATION_REQUIRED_DETAIL,
    CONTENT_SECURITY_POLICY,
    CSRF_COOKIE_NAME,
    CSRF_COOKIE_PATH,
    CSRF_FORM_FIELD,
    DEV_ADMIN_ACTOR_HEADER,
    FHIR_PATH_PREFIX,
    MAX_FORM_BODY_BYTES,
    MAX_FORM_FIELD_COUNT,
    MYCARLOS_API_PREFIX,
    MYCARLOS_LINK_PATH,
    NO_STORE_PATHS,
    NOT_FOUND_DETAIL,
    PACKAGE_DIR,
    PORTAL_SESSION_COOKIE_NAME,
    PORTAL_SESSION_COOKIE_PATH,
    SECURITY_HEADERS,
    SERVICE_UNAVAILABLE_DETAIL,
    AccountSectionNotice,
    account_form_error_notice,
    clear_portal_session_cookie,
    constant_time_text_equals,
    create_csrf_token,
    fhir_operation_outcome_response,
    first_form_value,
    get_request_client_network,
    get_request_client_reference,
    get_urlencoded_form_values,
    index_template_context,
    is_maintenance_exempt_path,
    is_portal_path,
    is_rate_limited_path,
    is_urlencoded_form_request,
    is_valid_csrf_submission,
    portal_template_context,
    request_locale,
    sanitized_validation_errors,
    service_notice_response,
    set_csrf_cookie,
    templates,
    wants_html_error_page,
)

logger = logging.getLogger(__name__)

_REPORTED_HTTP_ERROR = "_carlos_portal_reported_http_error"


def _redact_reported_http_error(record: logging.LogRecord) -> bool:
    """Keep Uvicorn's error signal when it sees a fault the portal already reported."""
    if record.msg == "Exception in ASGI application\n" and record.exc_info:
        error = record.exc_info[1]
        if isinstance(error, Exception) and vars(error).get(_REPORTED_HTTP_ERROR) is True:
            record.msg = "Exception in portal HTTP request (%s)"
            record.args = (type(error).__name__,)
            record.exc_info = None
            record.exc_text = None
    return True


_STATIC_MOUNT_PATH = "/static"
_AUTH_POST_RATE_LIMIT_FLOWS = {
    "/auth/password-reset/request": "password-reset-request",
    "/auth/password-reset/complete": "password-reset-complete",
    "/auth/mfa/verify": "mfa-verify",
    "/auth/mfa/resend": "mfa-resend",
    # Signed in, but each checks the current password (Argon2id, under the account's row lock) or
    # a code, or sends one, so each gets the auth budget in its own bucket instead of the general
    # one (#194, #216).
    "/portal/account/contact": "account-contact",
    "/portal/account/contact/confirm-phone": "account-contact-confirm-phone",
    "/portal/account/contact/resend-phone": "account-contact-resend-phone",
    "/portal/account/password": "account-password",
    "/portal/account/mfa": "account-mfa",
    "/portal/mycarlos/mfa": "mycarlos-mfa",
}
# Revealing an email password checks the current password too; the record id is part of the path,
# so these are matched by pattern. The page and the API share one bucket: one password check each.
# The id is any one segment, not only digits: the route's int parameter also takes "+7", "7.0",
# "1_0" and padded spellings, and a spelling it refuses costs one request of this budget, no more.
_AUTH_POST_RATE_LIMIT_PATTERNS = (
    (re.compile(r"/(?:api/patient|portal)/email-passwords/[^/]+/reveal"), "email-password-reveal"),
)


def _auth_post_rate_limit_flow(path: str) -> str | None:
    """The auth-budget bucket name of a POST to `path`, or None for the general budget."""
    flow = _AUTH_POST_RATE_LIMIT_FLOWS.get(path)
    if flow is not None:
        return flow
    for pattern, name in _AUTH_POST_RATE_LIMIT_PATTERNS:
        if pattern.fullmatch(path):
            return name
    return None


class _PortalStaticFiles(StaticFiles):
    def get_path(self, scope: Scope) -> str:
        # Use the application path captured before Mount extends root_path. A stripping
        # proxy leaves scope.path without the deployment prefix, unlike the mount root.
        # This lookup-only copy preserves the original URI and security classification;
        # StaticFiles still normalizes the name and enforces filesystem containment.
        asset_scope = dict(scope)
        asset_scope["path"] = scope["state"]["_portal_application_path"]
        asset_scope["root_path"] = _STATIC_MOUNT_PATH
        return super().get_path(asset_scope)


def build_portal_runtime(
    settings: Settings,
    *,
    email_sender: PortalEmailSender | None = None,
    sms_sender: PortalSmsSender | None = None,
    apns_http_client: HttpClient | None = None,
) -> PortalRuntime:
    # Development without a configured secret gets an ephemeral one, so tokens minted by this
    # process stay valid for its lifetime and nothing survives a restart.
    token_keys = PortalTokenKeys.derive(
        settings.session_secret.get_secret_value()
        if settings.session_secret is not None
        else token_urlsafe(32)
    )
    identity_proof_secret = (
        settings.identity_proof_secret.get_secret_value()
        if settings.identity_proof_secret is not None
        else token_urlsafe(32)
    )
    audit_hash_secret = (
        settings.audit_hash_secret.get_secret_value()
        if settings.audit_hash_secret is not None
        else token_urlsafe(32)
    )
    outbox_encryption_keys = settings.resolved_outbox_keyring
    outbox_active_key_id = settings.outbox_active_key_id
    if not outbox_encryption_keys:
        outbox_encryption_keys = {outbox_active_key_id: token_urlsafe(32)}
    outbox_encryption_secret = outbox_encryption_keys[outbox_active_key_id]
    unlock_secret_encryption_keys = settings.resolved_unlock_secret_keyring
    if not unlock_secret_encryption_keys:
        unlock_secret_encryption_keys = {"primary": token_urlsafe(32)}
    unlock_secret_active_key_id = settings.unlock_secret_active_key_id
    unlock_secret_encryption_secret = unlock_secret_encryption_keys[unlock_secret_active_key_id]
    # Packaged data that a bad build can truncate or corrupt. Loading it here turns that into a
    # startup failure instead of a 500 the first time CARLOS asks for a passphrase, which could be
    # long after the deploy and is invisible to the readiness probe. The loader is lru_cached, so
    # the parse is paid once either way.
    load_unlock_secret_words()
    database_engine = create_portal_engine(
        settings.database_url,
        pool_size=settings.database_pool_size,
        max_overflow=settings.database_max_overflow,
        pool_timeout_seconds=settings.database_pool_timeout_seconds,
        connect_timeout_seconds=settings.database_connect_timeout_seconds,
        statement_timeout_ms=settings.database_statement_timeout_ms,
        lock_timeout_ms=settings.database_lock_timeout_ms,
        sqlite_busy_timeout_ms=settings.sqlite_busy_timeout_ms,
    )
    session_factory = create_session_factory(database_engine)
    activation_rate_limit = ActivationRateLimit(
        failure_window=timedelta(seconds=settings.activation_failure_window_seconds),
        max_failures_per_invite=settings.activation_max_failures_per_invite,
        max_failures_per_client=settings.activation_max_failures_per_client,
    )
    auth_policy = auth_policy_from_settings(settings)
    rate_limiter = InMemoryRateLimiter(
        window_seconds=settings.global_rate_limit_window_seconds,
        max_requests=settings.global_rate_limit_max_requests,
        max_buckets=settings.rate_limit_max_buckets,
    )
    auth_rate_limiter = InMemoryRateLimiter(
        window_seconds=settings.auth_rate_limit_window_seconds,
        max_requests=settings.auth_rate_limit_max_requests,
        max_buckets=settings.rate_limit_max_buckets,
    )
    network_rate_limiter = InMemoryRateLimiter(
        window_seconds=settings.global_rate_limit_window_seconds,
        max_requests=settings.global_rate_limit_max_requests * CLIENT_NETWORK_BUDGET_FACTOR,
        max_buckets=settings.rate_limit_max_buckets,
    )
    auth_network_rate_limiter = InMemoryRateLimiter(
        window_seconds=settings.auth_rate_limit_window_seconds,
        max_requests=settings.auth_rate_limit_max_requests * CLIENT_NETWORK_BUDGET_FACTOR,
        max_buckets=settings.rate_limit_max_buckets,
    )
    metrics = PortalOperationalMetrics()
    return PortalRuntime(
        settings=settings,
        database_engine=database_engine,
        session_factory=session_factory,
        token_keys=token_keys,
        identity_proof_secret=identity_proof_secret,
        audit_hash_secret=audit_hash_secret,
        outbox_encryption_secret=outbox_encryption_secret,
        outbox_encryption_keys=outbox_encryption_keys,
        outbox_active_key_id=outbox_active_key_id,
        unlock_secret_encryption_secret=unlock_secret_encryption_secret,
        unlock_secret_encryption_keys=unlock_secret_encryption_keys,
        unlock_secret_active_key_id=unlock_secret_active_key_id,
        activation_rate_limit=activation_rate_limit,
        auth_policy=auth_policy,
        rate_limiter=rate_limiter,
        auth_rate_limiter=auth_rate_limiter,
        network_rate_limiter=network_rate_limiter,
        auth_network_rate_limiter=auth_network_rate_limiter,
        email_sender=(
            email_sender if email_sender is not None else build_portal_email_sender(settings)
        ),
        sms_sender=(sms_sender if sms_sender is not None else build_portal_sms_sender(settings)),
        # iPhone push: None while it is off; a bad key file or a missing HTTP client stops the
        # portal here, at start-up.
        availability_dispatch=availability_dispatch_for(
            settings, session_factory, apns_http_client, record_failure=metrics.record_failure
        ),
        operational_metrics=metrics,
    )


def record_audit_retention_override(runtime: PortalRuntime) -> None:
    """Log and audit a deployment running below the regulatory-default audit retention.

    Shortening retention is a legitimate response to a deletion obligation, but it narrows the
    security trail, so it must not be a silent property of an environment variable. Written into
    the trail itself so the shortening is visible to whoever later asks why an event is missing.

    Best-effort: a portal that cannot write this row must still start, because refusing to boot
    would turn a database hiccup into an outage. The log line survives either way.
    """
    settings = runtime.settings
    if not settings.audit_retention_is_shortened:
        return
    logger.warning(
        "Audit retention is configured below the regulatory default: %s days (default %s)",
        settings.audit_retention_days,
        DEFAULT_AUDIT_RETENTION_DAYS,
    )
    try:
        with runtime.session_factory() as session:
            with session.begin():
                record_audit_event(
                    session,
                    event_type=AUDIT_EVENT_RETENTION_POLICY_OVERRIDE,
                    outcome=AUDIT_OUTCOME_SUCCESS,
                    actor_type=AUDIT_ACTOR_TYPE_SYSTEM,
                    actor="configuration",
                    clinic_id=settings.clinic_id,
                    resource_type="audit_retention",
                    reason=f"retention_days={settings.audit_retention_days}",
                )
    except SQLAlchemyError as exc:
        runtime.operational_metrics.record_failure("retention_policy_audit")
        logger.error(  # NOSONAR - traceback details can contain patient/database values
            "Audit-retention override could not be recorded: %s",
            type(exc).__name__,
        )


def warn_if_self_signup_counts_peer_addresses(settings: Settings) -> None:
    """Warn once at start-up when self sign-up's per-client limit can only see the direct peer.

    Without PATIENT_PORTAL_TRUSTED_CLIENT_IP_HEADER the limit counts the connection's own address.
    Behind a reverse proxy that is the proxy, so every patient shares one count, and the uniform
    sign-up page hides the refusals from them. Direct exposure without a proxy is fine, so this is a
    warning, not a start-up failure.
    """
    if settings.self_signup_enabled and settings.trusted_client_ip_header is None:
        logger.warning(
            "Self sign-up is on without PATIENT_PORTAL_TRUSTED_CLIENT_IP_HEADER: its per-client "
            "limit counts the direct peer address, which behind a reverse proxy is shared by "
            "every patient"
        )


def build_lifespan(
    database_engine: Engine,
    runtime: PortalRuntime | None = None,
) -> Callable[[FastAPI], AsyncGenerator[None, None]]:
    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncGenerator[None, None]:
        if runtime is not None:
            record_audit_retention_override(runtime)
            warn_if_self_signup_counts_peer_addresses(runtime.settings)
        try:
            if (
                runtime is not None
                and runtime.settings.mycarlos_delivery_enabled
                and runtime.settings.mycarlos_mailbox_enabled
            ):
                from carlos_patient_portal.mailbox_worker import run_worker
                from carlos_patient_portal.mycarlos_availability_dispatch import (
                    dispatcher_for,
                    run_dispatch_worker,
                )

                dispatcher = dispatcher_for(runtime)
                async with anyio.create_task_group() as workers:
                    workers.start_soon(run_worker, runtime)
                    if dispatcher is not None:
                        workers.start_soon(run_dispatch_worker, dispatcher, runtime)
                    try:
                        yield
                    finally:
                        workers.cancel_scope.cancel()
            else:
                yield
        finally:
            database_engine.dispose()

    return lifespan


def _request_application_path(request: Request) -> str:
    """Keep the portal boundary path when child mounts change root_path during dispatch."""
    path = getattr(request.state, "_portal_application_path", None)
    return request.url.path if path is None else path


def register_exception_handlers(app: FastAPI, runtime: PortalRuntime) -> None:
    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request,
        exc: RequestValidationError,
    ) -> Response:
        if _request_application_path(request).startswith(FHIR_PATH_PREFIX):
            return fhir_operation_outcome_response(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                code="invalid",
                diagnostics="request parameters are invalid",
            )
        if _request_application_path(request) == "/auth/login" and is_urlencoded_form_request(
            request
        ):
            csrf_token = create_csrf_token(runtime.token_keys.csrf)
            response = templates.TemplateResponse(
                request=request,
                name="index.jinja",
                context=index_template_context(
                    request,
                    settings=runtime.settings,
                    csrf_token=csrf_token,
                    error_message=portal_text(request_locale(request))[
                        "incorrect_username_or_password"
                    ],
                ),
                status_code=status.HTTP_400_BAD_REQUEST,
            )
            set_csrf_cookie(
                response,
                csrf_token,
                settings=runtime.settings,
                path=CSRF_COOKIE_PATH,
            )
            return response
        if wants_html_error_page(request):
            return service_notice_response(
                request,
                settings=runtime.settings,
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                heading_key="request_failed_heading",
                message_key="request_failed_details",
                retry_after_seconds=None,
            )
        return JSONResponse(
            status_code=422,
            content={"detail": sanitized_validation_errors(exc)},
        )

    @app.exception_handler(FhirApiError)
    async def fhir_api_error_handler(
        _: Request,
        exc: FhirApiError,
    ) -> JSONResponse:
        return fhir_operation_outcome_response(
            status_code=exc.status_code,
            code=exc.code,
            diagnostics=exc.diagnostics,
        )

    @app.exception_handler(PasswordHashUnusableError)
    async def password_hash_unusable_handler(
        request: Request,
        exc: PasswordHashUnusableError,
    ) -> Response:
        # A stored hash that cannot be evaluated is a server-side data fault, not a bad password.
        # Returning 401/403 here would tell the patient they mistyped and, on the settings screen,
        # would charge the attempt to a lockout budget they cannot recover from.
        request.app.state.operational_metrics.record_failure("password_hash_unusable")
        logger.error("Stored password hash is unusable; credential check cannot be completed")
        if wants_html_error_page(request):
            return service_notice_response(
                request,
                settings=runtime.settings,
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                heading_key="service_unavailable_heading",
                message_key="service_unavailable_details",
                retry_after_seconds=1,
            )
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"detail": SERVICE_UNAVAILABLE_DETAIL},
            headers={"Retry-After": "1"},
        )

    @app.exception_handler(StarletteHTTPException)
    async def http_exception_handler(
        request: Request,
        exc: StarletteHTTPException,
    ) -> Response:
        """Answer an aborted request in the medium the caller is actually using.

        No handler was registered for HTTPException, so Starlette's default rendered
        {"detail": ...} as raw JSON. A patient who left the account page open past the
        60-minute CSRF token TTL and then submitted got that JSON in their browser window,
        with no way back to the portal - the most reachable instance of a broad gap.
        """
        if _request_application_path(request).startswith(FHIR_PATH_PREFIX):
            return fhir_operation_outcome_response(
                status_code=exc.status_code,
                code="processing",
                diagnostics=str(exc.detail),
            )
        if wants_html_error_page(request):
            response = service_notice_response(
                request,
                settings=runtime.settings,
                status_code=exc.status_code,
                heading_key="request_failed_heading",
                message_key="request_failed_details",
                retry_after_seconds=None,
            )
            # Keep the headers the exception set (a 405's Allow, a Retry-After).
            response.headers.update(getattr(exc, "headers", None) or {})
            return response
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.detail},
            headers=getattr(exc, "headers", None) or {},
        )

    @app.exception_handler(SQLAlchemyError)
    @app.exception_handler(Exception)
    async def unhandled_exception_handler(
        request: Request,
        exc: Exception,
    ) -> Response:
        """Keep an unexpected fault inside the contract the endpoint advertises.

        register_exception_handlers covered four exception types, so anything else surfaced as a
        bare 500 - not even an OperationOutcome, which the CapabilityStatement promises for
        /fhir/**. The exception is not echoed: these bodies are patient-visible, and the values
        that reach them are PHI.
        """
        request.app.state.operational_metrics.record_failure("unhandled_exception")
        # Exception strings and tracebacks from SQLAlchemy can include the SQL statement and its
        # bound patient values. Keep the application log useful without copying that material into
        # a sink whose redaction policy is outside this process.
        logger.error("Unhandled portal error: %s", type(exc).__name__)
        response: Response | None = None
        if _request_application_path(request).startswith(FHIR_PATH_PREFIX):
            response = fhir_operation_outcome_response(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                code="exception",
                diagnostics="the request could not be completed",
            )
        elif wants_html_error_page(request):
            try:
                response = service_notice_response(
                    request,
                    settings=runtime.settings,
                    status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                    heading_key="service_unavailable_heading",
                    message_key="service_unavailable_details",
                    retry_after_seconds=None,
                )
            except Exception as render_error:
                # A fault while drawing the page must not lose the 500 itself.
                logger.error(
                    "Portal error page could not be rendered: %s", type(render_error).__name__
                )
        if response is None:
            response = JSONResponse(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                content={"detail": "the request could not be completed"},
            )
        # This handler runs outside the middleware that adds these to every other response, so
        # its answer gets them here. An error answer is never cached.
        apply_standard_response_headers(request, response, runtime.settings)
        response.headers.setdefault("Cache-Control", "no-store")
        # Starlette re-raises an unexpected fault after serving this response. Mark the
        # original exception so the server log can omit its private detail and cause.
        vars(exc)[_REPORTED_HTTP_ERROR] = True
        return response

    @app.exception_handler(OperationalError)
    async def database_operational_error_handler(
        request: Request,
        exc: OperationalError,
    ) -> Response:
        request.app.state.operational_metrics.record_failure("database")
        logger.warning("Portal database operation unavailable: %s", type(exc.orig).__name__)
        if _request_application_path(request).startswith(FHIR_PATH_PREFIX):
            return fhir_operation_outcome_response(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                code="transient",
                diagnostics=SERVICE_UNAVAILABLE_DETAIL,
            )
        if wants_html_error_page(request):
            return service_notice_response(
                request,
                settings=runtime.settings,
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                heading_key="service_unavailable_heading",
                message_key="service_unavailable_details",
                retry_after_seconds=1,
            )
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"detail": SERVICE_UNAVAILABLE_DETAIL},
            headers={"Retry-After": "1"},
        )


def apply_standard_response_headers(
    request: Request,
    response: Response,
    settings: Settings,
) -> None:
    """The security and caching headers every portal response carries.

    The middleware applies them to every response. The 500 handler runs outside the middleware,
    so it applies them to its error page itself.
    """
    path = _request_application_path(request)
    for header, value in SECURITY_HEADERS.items():
        response.headers.setdefault(header, value)
    if not path.startswith("/api/"):
        response.headers.setdefault("Content-Security-Policy", CONTENT_SECURITY_POLICY)

    if (
        path in NO_STORE_PATHS
        or path.startswith("/auth/")
        or path.startswith("/api/patient/")
        or path.startswith(MYCARLOS_API_PREFIX)
        or path.startswith(FHIR_PATH_PREFIX)
        or is_portal_path(path)
        or path.startswith("/internal/")
        or path.startswith("/dev/admin/")
    ):
        response.headers.setdefault("Cache-Control", "no-store")
        response.headers.setdefault("Pragma", "no-cache")

    if settings.is_production:
        response.headers.setdefault(
            "Strict-Transport-Security",
            "max-age=31536000; includeSubDomains",
        )


def register_security_middleware(app: FastAPI, runtime: PortalRuntime) -> None:
    settings = runtime.settings

    async def record_operational_signal(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        supplied_request_id = request.headers.get("X-Request-ID", "")
        request_id = (
            supplied_request_id
            if 1 <= len(supplied_request_id) <= 64
            and all(character.isalnum() or character in "._-" for character in supplied_request_id)
            else token_urlsafe(12)
        )
        started_at = monotonic()
        status_code = status.HTTP_500_INTERNAL_SERVER_ERROR
        try:
            response = await call_next(request)
            status_code = response.status_code
            response.headers["X-Request-ID"] = request_id
            return response
        finally:
            duration_ms = round((monotonic() - started_at) * 1000)
            runtime.operational_metrics.record_request(status_code, duration_ms)
            route = request.scope.get("route")
            route_path = getattr(route, "path", "unmatched")
            logger.info(
                "%s",
                json.dumps(
                    {
                        "event": "http_request",
                        "request_id": request_id,
                        "method": request.method,
                        "route": route_path,
                        "status": status_code,
                        "duration_ms": duration_ms,
                    },
                    separators=(",", ":"),
                    sort_keys=True,
                ),
            )

    async def add_security_headers(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        path = get_route_path(request.scope)
        request.state._portal_application_path = path
        if settings.maintenance_mode and not is_maintenance_exempt_path(
            path, method=request.method
        ):
            if path.startswith(FHIR_PATH_PREFIX):
                response = fhir_operation_outcome_response(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    code="transient",
                    diagnostics=SERVICE_UNAVAILABLE_DETAIL,
                )
            elif wants_html_error_page(request):
                # A patient who navigated here in a browser gets a page, not a raw JSON body.
                response = service_notice_response(
                    request,
                    settings=settings,
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    heading_key="service_maintenance_heading",
                    message_key="service_maintenance_details",
                    retry_after_seconds=settings.maintenance_retry_after_seconds,
                )
            else:
                response = JSONResponse(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    content={"detail": SERVICE_UNAVAILABLE_DETAIL},
                )
            response.headers["Retry-After"] = str(settings.maintenance_retry_after_seconds)
        elif is_rate_limited_path(path):
            is_login = path == "/auth/login"
            # Linking a device checks a one-time code, so it gets the login limiter's stricter
            # budget, in its own bucket.
            is_mycarlos_link = path == MYCARLOS_LINK_PATH
            # Classify the canonical path before parsing recovery or MFA bodies. Each flow
            # uses the existing per-process auth budget independently of login and linking.
            auth_post_flow = _auth_post_rate_limit_flow(path) if request.method == "POST" else None
            limiter = (
                runtime.auth_rate_limiter
                if is_login or is_mycarlos_link or auth_post_flow is not None
                else runtime.rate_limiter
            )
            client_reference = get_request_client_reference(request, settings)
            if is_login:
                bucket_prefix = "login:"
            elif is_mycarlos_link:
                bucket_prefix = "mycarlos-link:"
            elif auth_post_flow is not None:
                bucket_prefix = f"{auth_post_flow}:"
            else:
                bucket_prefix = ""
            bucket = f"{bucket_prefix}{client_reference}"
            retry_after_seconds = limiter.consume(bucket)
            network_limiter = (
                runtime.auth_network_rate_limiter
                if limiter is runtime.auth_rate_limiter
                else runtime.network_rate_limiter
            )
            if retry_after_seconds is None and network_limiter is not None:
                # The second tier (#208): an IPv6 client's address is one of 2**64 in its network,
                # so the per-address bucket above is spent by choosing another. Charged only for
                # a request the first tier let through, to the same flow's bucket name.
                client_network = get_request_client_network(request, settings)
                if client_network != client_reference:
                    retry_after_seconds = network_limiter.consume(
                        f"{bucket_prefix}{client_network}"
                    )
            if retry_after_seconds is None:
                response = await call_next(request)
            elif path.startswith(FHIR_PATH_PREFIX):
                response = fhir_operation_outcome_response(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    code="throttled",
                    diagnostics="too many requests",
                )
                response.headers["Retry-After"] = str(retry_after_seconds)
            elif wants_html_error_page(request):
                response = service_notice_response(
                    request,
                    settings=settings,
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    heading_key="service_busy_heading",
                    message_key="service_busy_details",
                    retry_after_seconds=retry_after_seconds,
                )
            else:
                response = JSONResponse(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    content={"detail": "too many requests"},
                    headers={"Retry-After": str(retry_after_seconds)},
                )
        else:
            response = await call_next(request)
        apply_standard_response_headers(request, response, settings)
        return response

    # Registration order is nesting order, and it is inverted: add_middleware inserts at
    # position 0, so the LAST registered middleware is the outermost. record_operational_signal
    # must therefore be registered after add_security_headers, not before.
    #
    # add_security_headers short-circuits maintenance and rate-limit responses without calling
    # call_next. With the metrics middleware inside it, those responses were the ones that never
    # got counted: a credential-stuffing burst tripping auth_rate_limiter produced 429s that
    # were absent from operational_metrics, emitted no http_request log line and carried no
    # X-Request-ID, so /internal/metrics showed a quiet service for the duration of the attack.
    # The body limit goes first, so it is innermost: its 413 still passes through the security
    # headers and the request log.
    app.add_middleware(BodyLimitMiddleware)
    app.middleware("http")(add_security_headers)
    app.middleware("http")(record_operational_signal)


def build_route_dependencies(runtime: PortalRuntime) -> RouteDependencies:
    settings = runtime.settings

    def get_app_database_session() -> Generator[Session, None, None]:
        with runtime.session_factory() as session:
            try:
                yield session
                session.commit()
            except BaseException:
                session.rollback()
                raise

    def require_internal_health_token(
        authorization: Annotated[str | None, Header()] = None,
    ) -> None:
        if settings.internal_health_token is None:
            return

        scheme, _, supplied_token = (authorization or "").partition(" ")
        expected_token = settings.internal_health_token.get_secret_value().strip()
        if scheme.lower() != "bearer" or not constant_time_text_equals(
            supplied_token, expected_token
        ):
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=NOT_FOUND_DETAIL)

    def require_dev_admin_token(
        authorization: Annotated[str | None, Header()] = None,
    ) -> None:
        if settings.dev_admin_token is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=NOT_FOUND_DETAIL)

        scheme, _, supplied_token = (authorization or "").partition(" ")
        expected_token = settings.dev_admin_token.get_secret_value().strip()
        if scheme.lower() != "bearer" or not constant_time_text_equals(
            supplied_token, expected_token
        ):
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=NOT_FOUND_DETAIL)

    def get_dev_admin_actor(
        _: Annotated[None, Depends(require_dev_admin_token)],
        actor_header: Annotated[str | None, Header(alias=DEV_ADMIN_ACTOR_HEADER)] = None,
    ) -> str:
        try:
            return normalize_staff_actor(actor_header or "dev-admin")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="invalid staff actor") from exc

    def render_index_response(
        request: Request,
        *,
        status_code: int = status.HTTP_200_OK,
        error_message: str | None = None,
        notice_message: str | None = None,
    ) -> Response:
        csrf_token = create_csrf_token(runtime.token_keys.csrf)
        response = templates.TemplateResponse(
            request=request,
            name="index.jinja",
            context=index_template_context(
                request,
                settings=settings,
                csrf_token=csrf_token,
                error_message=error_message,
                notice_message=notice_message,
            ),
            status_code=status_code,
        )
        set_csrf_cookie(response, csrf_token, settings=settings, path=CSRF_COOKIE_PATH)
        return response

    def get_authorization_bearer_token(
        authorization: Annotated[str | None, Header()] = None,
    ) -> str:
        scheme, _, supplied_token = (authorization or "").partition(" ")
        if scheme.lower() != "bearer" or not supplied_token.strip():
            raise HTTPException(status_code=401, detail=AUTHENTICATION_REQUIRED_DETAIL)
        return supplied_token.strip()

    portal_failure_budget = AuditFailureBudget()
    fhir_failure_budget = AuditFailureBudget()
    missing_header_log_budget = AuditFailureBudget(free_rows_per_client=1)

    def note_request_without_authorization(request: Request) -> None:
        """Count a request that carries no Authorization header; it writes no audit row (#209).

        Such a request proves nothing about who sent it and costs nothing to repeat, so a row per
        request let any client fill a 25-year table at the request limiter's rate. It is counted
        in the operational metrics, and logged once per client per window.
        """
        runtime.operational_metrics.record_failure("authorization_header_missing")
        # Keyed by the client's network, not its address: an IPv6 client sending each request
        # from a new address in its /64 would otherwise get a fresh window every time (#208).
        client_hash = hash_sensitive_reference(
            runtime.audit_hash_secret,
            "portal_client",
            get_request_client_network(request, settings),
        )
        decision = missing_header_log_budget.admit(client_hash)
        for summary in decision.summaries:
            logger.warning(
                "Requests without an Authorization header: client=%s count=%d (window ended)",
                summary.client[:12],
                summary.count + 1,
            )
        if decision.write_row:
            logger.warning(
                "Request without an Authorization header refused: client=%s", client_hash[:12]
            )

    def record_refused_bearer(
        session: Session,
        *,
        budget: AuditFailureBudget,
        event_type: str,
        client_domain: str,
        request: Request,
        resource_type: str | None,
    ) -> None:
        """Audit a refused bearer token within the client's budget (#209).

        The first few refusals of a client in each window are ordinary rows. The rest are folded:
        each ended window of a client gets one ``authentication_failed_suppressed`` row whose
        ``resource_id`` carries the count (no schema change), written by the next refusal to
        reach this process. The first suppression of a window is also logged, so a count held in
        memory at a restart is not the only trace of it.
        """
        client_hash = hash_sensitive_reference(
            runtime.audit_hash_secret,
            client_domain,
            get_request_client_reference(request, settings),
        )
        # The budget is keyed by the client's network (the address itself for IPv4), so rotating
        # through the addresses of an IPv6 /64 spends one budget (#208). A written row keeps the
        # per-address hash; a summary row carries the budget's key, the hash of the network.
        budget_key = hash_sensitive_reference(
            runtime.audit_hash_secret,
            client_domain,
            get_request_client_network(request, settings),
        )
        decision = budget.admit(budget_key)
        for summary in decision.summaries:
            record_audit_event(
                session,
                event_type=event_type,
                outcome=AUDIT_OUTCOME_FAILURE,
                actor_type=AUDIT_ACTOR_TYPE_PATIENT,
                client_reference_hash=summary.client,
                resource_type=resource_type,
                resource_id=f"suppressed={summary.count}",
                reason=AUDIT_REASON_AUTHENTICATION_FAILED_SUPPRESSED,
            )
        if decision.write_row:
            record_audit_event(
                session,
                event_type=event_type,
                outcome=AUDIT_OUTCOME_FAILURE,
                actor_type=AUDIT_ACTOR_TYPE_PATIENT,
                client_reference_hash=client_hash,
                resource_type=resource_type,
                reason="authentication_failed",
            )
        else:
            runtime.operational_metrics.record_failure("audit_failure_suppressed")
            if decision.first_suppressed:
                logger.warning(
                    "Refused bearer tokens past the audit budget: client=%s event=%s",
                    client_hash[:12],
                    event_type,
                )
        session.commit()

    def record_refused_fhir_bearer(request: Request, session: Session) -> None:
        record_refused_bearer(
            session,
            budget=fhir_failure_budget,
            event_type=AUDIT_EVENT_FHIR_SEARCH,
            client_domain="fhir_client",
            request=request,
            resource_type=_request_application_path(request).split("/")[2][:64],
        )

    def reject_portal_authentication(request: Request, session: Session) -> None:
        record_refused_bearer(
            session,
            budget=portal_failure_budget,
            event_type=AUDIT_EVENT_LOGIN,
            client_domain="portal_client",
            request=request,
            resource_type=None,
        )

    def get_authenticated_portal_session(
        request: Request,
        session: Annotated[Session, function_scoped_database_dependency(get_app_database_session)],
        authorization: Annotated[str | None, Header()] = None,
    ) -> AuthenticatedPortalSession:
        if not (authorization or "").strip():
            note_request_without_authorization(request)
            raise HTTPException(status_code=401, detail=AUTHENTICATION_REQUIRED_DETAIL)
        scheme, _, supplied_token = (authorization or "").partition(" ")
        if scheme.lower() != "bearer" or not supplied_token.strip():
            reject_portal_authentication(request, session)
            raise HTTPException(status_code=401, detail=AUTHENTICATION_REQUIRED_DETAIL)
        try:
            return authenticate_session_token(
                session,
                clinic_id=settings.clinic_id,
                session_token=supplied_token.strip(),
                session_token_secret=runtime.token_keys.session,
                idle_timeout=runtime.auth_policy.session_idle_timeout,
            )
        except (PortalSessionInvalidError, ValueError) as exc:
            # These JSON routes serve the same PHI as the FHIR surface, so failed bearer
            # authentication must be equally visible to an investigator. The commit also persists
            # any revocation authenticate_session_token wrote (idle timeout, account disabled),
            # which the dependency teardown would otherwise roll back on this error path.
            reject_portal_authentication(request, session)
            raise HTTPException(status_code=401, detail=AUTHENTICATION_REQUIRED_DETAIL) from exc

    def get_authenticated_fhir_session(
        request: Request,
        session: Annotated[Session, function_scoped_database_dependency(get_app_database_session)],
        authorization: Annotated[str | None, Header()] = None,
    ) -> AuthenticatedPortalSession:
        if not (authorization or "").strip():
            note_request_without_authorization(request)
            raise FhirApiError(
                status_code=status.HTTP_401_UNAUTHORIZED,
                code="login",
                diagnostics=AUTHENTICATION_REQUIRED_DETAIL,
            )
        scheme, _, supplied_token = (authorization or "").partition(" ")
        if scheme.lower() != "bearer" or not supplied_token.strip():
            record_refused_fhir_bearer(request, session)
            raise FhirApiError(
                status_code=status.HTTP_401_UNAUTHORIZED,
                code="login",
                diagnostics=AUTHENTICATION_REQUIRED_DETAIL,
            )
        try:
            return authenticate_session_token(
                session,
                clinic_id=settings.clinic_id,
                session_token=supplied_token.strip(),
                session_token_secret=runtime.token_keys.session,
                idle_timeout=runtime.auth_policy.session_idle_timeout,
            )
        except (PortalSessionInvalidError, ValueError) as exc:
            record_refused_fhir_bearer(request, session)
            raise FhirApiError(
                status_code=status.HTTP_401_UNAUTHORIZED,
                code="login",
                diagnostics=AUTHENTICATION_REQUIRED_DETAIL,
            ) from exc

    def get_authenticated_portal_cookie_session(
        request: Request,
        session: Session,
    ) -> AuthenticatedPortalSession:
        session_token = request.cookies.get(PORTAL_SESSION_COOKIE_NAME)
        if session_token is None:
            raise PortalSessionInvalidError()
        return authenticate_session_token(
            session,
            clinic_id=settings.clinic_id,
            session_token=session_token,
            session_token_secret=runtime.token_keys.session,
            idle_timeout=runtime.auth_policy.session_idle_timeout,
        )

    def render_portal_page(
        request: Request,
        session: Session,
        *,
        active_module: str,
        status_code: int = status.HTTP_200_OK,
        account_notice: str | None = None,
        account_section_notice: AccountSectionNotice | None = None,
        account_error: str | None = None,
        email_password_search: str | None = None,
        email_password_provider: str | None = None,
        email_password_date_from: date | None = None,
        email_password_date_to: date | None = None,
        email_password_page: int = 1,
        email_password_filter_error: str | None = None,
        selected_message: PatientPortalBookingPrompt | None = None,
        selected_payment_request: PatientPortalPaymentRequest | None = None,
        message_not_found: bool = False,
        message_error: str | None = None,
        message_filter: str | None = None,
        message_page: int = 1,
        message_search: str | None = None,
        authenticated_session: AuthenticatedPortalSession | None = None,
        mycarlos: MyCarlosViewModel | None = None,
    ) -> Response:
        if authenticated_session is None:
            try:
                authenticated_session = get_authenticated_portal_cookie_session(request, session)
            except (PortalSessionInvalidError, ValueError):
                response = RedirectResponse(
                    request.url_for("index").path,
                    status_code=status.HTTP_303_SEE_OTHER,
                )
                clear_portal_session_cookie(response, settings=settings)
                return response

        if (
            settings.mycarlos_delivery_enabled
            and active_module in {"account", "mycarlos"}
            and mycarlos is None
        ):
            mycarlos = assemble_mycarlos_devices(
                session,
                authenticated_session.account,
                account_path=request.url_for("portal_account").path,
                locale=request_locale(request),
                timezone_name=settings.clinic_timezone,
                portal_address=settings.public_base_url,
            )
        email_passwords: EmailPasswordDashboardViewModel | None = None
        if active_module == "email-passwords":
            email_passwords = assemble_email_password_dashboard(
                session,
                authenticated_session.account,
                search=email_password_search,
                provider=email_password_provider,
                date_from=email_password_date_from,
                date_to=email_password_date_to,
                page=email_password_page,
                timezone_name=settings.clinic_timezone,
                filter_error=email_password_filter_error,
                base_path=request.url_for("portal_email_passwords").path,
                locale=request_locale(request),
            )
        # The same answer the router's gate saw for this request (kept on the scope), so the page
        # never lists what a link on it would 404.
        switches = effective_switches(request.app, request.scope)
        messages_on = switches[PortalModule.CLINIC_MESSAGES]
        payment_requests_on = switches[PortalModule.PAYMENT_REQUESTS]
        messages: MessagesViewModel | None = None
        if active_module == "messages":
            messages = assemble_messages(
                session,
                authenticated_session.account,
                base_path=request.url_for("portal_messages").path,
                clinic_name=settings.clinic_name,
                booking_phone=settings.clinic_booking_phone,
                selected_prompt=selected_message,
                selected_payment_request=selected_payment_request,
                payment_instructions=settings.payment_instructions,
                not_found=message_not_found,
                timezone_name=settings.clinic_timezone,
                locale=request_locale(request),
                booking_locations=settings.resolved_booking_locations,
                wait_minutes=settings.booking_choice_wait_minutes,
                error=message_error,
                messages_on=messages_on,
                payment_requests_on=payment_requests_on,
                # The choice and decline routes are this module's: off, no times are offered.
                self_booking_on=switches[PortalModule.SELF_BOOKING],
                message_filter=message_filter,
                page=message_page,
                message_search=message_search,
            )
        new_message_count = 0
        if active_module == "dashboard":
            # Each counted by its own module, as the page lists them.
            account_id = authenticated_session.account.id
            if messages_on:
                new_message_count += count_unread_prompts_for_account(session, account_id)
            if payment_requests_on:
                new_message_count += count_unread_requests_for_account(session, account_id)
        documents_tile: DocumentsTileViewModel | None = None
        # The clinic's Documents tile switch: off shows no tile at all and reads no count. The live
        # tile links to the myCarlos page, which is off with linking and pickup, so that switch
        # hides it too (and the greyed "Future" one, which would promise what is off).
        documents_tile_on = (
            switches[PortalModule.DOCUMENTS_TILE] and switches[PortalModule.MYCARLOS_LINK_PICKUP]
        )
        if (
            active_module == "dashboard"
            and documents_tile_on
            and settings.mycarlos_delivery_enabled
            and settings.mycarlos_mailbox_enabled
        ):
            account_id = authenticated_session.account.id
            has_device = has_active_device(session, account_id)
            documents_tile = DocumentsTileViewModel(
                has_device=has_device,
                waiting_count=(
                    count_waiting_for_account(session, account_id, now=datetime.now(UTC))
                    if has_device
                    else 0
                ),
            )
        # The Account tab shows the phone code field only for a number waiting for its code (#150).
        phone_confirmation = (
            assemble_phone_confirmation(
                session,
                authenticated_session.account,
                code_ttl=timedelta(seconds=settings.phone_change_code_ttl_seconds),
            )
            if active_module == "account"
            else None
        )
        csrf_token = create_csrf_token(runtime.token_keys.csrf)
        response = templates.TemplateResponse(
            request=request,
            name="dashboard.jinja",
            context=portal_template_context(
                request,
                authenticated_session=authenticated_session,
                settings=settings,
                active_module=active_module,
                csrf_token=csrf_token,
                sms_mfa_available=runtime.sms_sender is not None,
                account_notice=account_notice,
                account_section_notice=account_section_notice,
                account_error=account_error,
                email_passwords=email_passwords,
                messages=messages,
                new_message_count=new_message_count,
                # The messages page lists both (modules.SHARED_ROUTE_MODULES): off only with both.
                messages_tile_on=messages_on or payment_requests_on,
                documents_tile=documents_tile,
                documents_tile_on=documents_tile_on,
                mycarlos=mycarlos,
                phone_confirmation=phone_confirmation,
            ),
            status_code=status_code,
        )
        set_csrf_cookie(
            response,
            csrf_token,
            settings=settings,
            path=PORTAL_SESSION_COOKIE_PATH,
        )
        return response

    async def get_portal_account_form_values(
        request: Request,
        *,
        csrf_error_detail: str,
    ) -> dict[str, list[str]]:
        form_values = await get_urlencoded_form_values(
            request,
            MAX_FORM_BODY_BYTES,
            MAX_FORM_FIELD_COUNT,
        )
        csrf_token = first_form_value(form_values, CSRF_FORM_FIELD)
        csrf_cookie = request.cookies.get(CSRF_COOKIE_NAME)
        if not is_valid_csrf_submission(csrf_token, csrf_cookie, runtime.token_keys.csrf):
            raise HTTPException(status_code=403, detail=csrf_error_detail)
        return form_values

    def get_portal_cookie_session_or_redirect(
        request: Request,
        session: Session,
    ) -> AuthenticatedPortalSession | RedirectResponse:
        try:
            return get_authenticated_portal_cookie_session(request, session)
        except (PortalSessionInvalidError, ValueError):
            response = RedirectResponse(
                request.url_for("index").path,
                status_code=status.HTTP_303_SEE_OTHER,
            )
            clear_portal_session_cookie(response, settings=settings)
            return response

    def render_account_change_error(
        request: Request,
        session: Session,
        *,
        status_code: int,
        message_key: str = "account_change_error",
        message_values: Mapping[str, object] | None = None,
    ) -> Response:
        # The error goes in the section of the form that was refused (#251). The line at the top
        # of the page is kept only for an address that is none of the three forms. `message_key`
        # picks one of the fixed texts (#262) and `message_values` fills its placeholders from
        # server constants; nothing from the request is shown.
        message = portal_text(request_locale(request))[message_key]
        if message_values:
            message = message.format(**message_values)
        notice = account_form_error_notice(message, request.url.path)
        return render_portal_page(
            request,
            session,
            active_module="account",
            status_code=status_code,
            account_section_notice=notice,
            account_error=None if notice else message,
        )

    return RouteDependencies(
        get_app_database_session=get_app_database_session,
        require_internal_health_token=require_internal_health_token,
        get_dev_admin_actor=get_dev_admin_actor,
        get_authorization_bearer_token=get_authorization_bearer_token,
        get_authenticated_portal_session=get_authenticated_portal_session,
        get_authenticated_fhir_session=get_authenticated_fhir_session,
        render_index_response=render_index_response,
        render_portal_page=render_portal_page,
        get_portal_account_form_values=get_portal_account_form_values,
        get_portal_cookie_session_or_redirect=get_portal_cookie_session_or_redirect,
        render_account_change_error=render_account_change_error,
    )


def create_app(
    settings: Settings | None = None,
    *,
    email_sender: PortalEmailSender | None = None,
    sms_sender: PortalSmsSender | None = None,
    apns_http_client: HttpClient | None = None,
) -> FastAPI:
    settings = settings or get_settings()
    # Before anything can serve a request, so no hash is ever produced with the module defaults
    # when the deployment configured something else.
    configure_password_hashing(
        max_concurrency=settings.password_hash_max_concurrency,
        time_cost=settings.password_hash_time_cost,
        memory_kib=settings.password_hash_memory_kib,
        parallelism=settings.password_hash_parallelism,
    )
    runtime = build_portal_runtime(
        settings,
        email_sender=email_sender,
        sms_sender=sms_sender,
        apns_http_client=apns_http_client,
    )

    app = FastAPI(
        title=settings.service_name,
        version="0.1.0",
        docs_url="/api/docs" if settings.is_development else None,
        redoc_url="/api/redoc" if settings.is_development else None,
        openapi_url="/api/openapi.json" if settings.is_development else None,
        lifespan=build_lifespan(runtime.database_engine, runtime),
        # Empty unless PATIENT_PORTAL_PUBLIC_BASE_URL carries a path; see Settings.root_path.
        root_path=settings.root_path,
    )
    app.state.settings = settings
    app.state.database_engine = runtime.database_engine
    app.state.session_factory = runtime.session_factory
    app.state.rate_limiter = runtime.rate_limiter
    app.state.auth_rate_limiter = runtime.auth_rate_limiter
    app.state.operational_metrics = runtime.operational_metrics
    app.state.unlock_secret_encryption_secret = runtime.unlock_secret_encryption_secret
    logging.getLogger("uvicorn.access").disabled = not settings.is_development
    logging.getLogger("uvicorn.error").addFilter(_redact_reported_http_error)
    app.mount(
        _STATIC_MOUNT_PATH,
        _PortalStaticFiles(directory=str(PACKAGE_DIR / "static")),
        name="static",
    )
    register_exception_handlers(app, runtime)
    # Registered BEFORE the security middleware: Starlette makes the last-registered middleware
    # outermost, so this one must be innermost. Outside it, a 429 from the rate limiter, a
    # maintenance 503 or a 413 from the body limit, all answered without reaching the route,
    # would each write a permanent row to the 25-year audit table (#192). (A body over the limit
    # whose length is not declared up front still reaches the route as a disconnect, and the audit
    # records that route's own status before the body limit replaces it with a 413.)
    if settings.is_internal_api_enabled:
        register_internal_failure_audit(app, runtime)
    register_security_middleware(app, runtime)
    register_app_routes(app, runtime)
    # After the last route is registered, so every module route in app.router.routes is the one
    # gated (see modules.install_module_gate). Every module is on until the clinic's switches exist.
    install_module_gate(app)
    # Added last so it ends up outermost: Starlette prepends each middleware, so registering the
    # host check first would let request logging, metrics, maintenance responses, and rate-limit
    # bucket consumption all run for a request whose Host header is rejected a layer later.
    app.add_middleware(
        TrustedHostMiddleware,
        allowed_hosts=list(settings.allowed_hosts),
    )
    return app


def register_app_routes(app: FastAPI, runtime: PortalRuntime) -> None:
    route_dependencies = build_route_dependencies(runtime)
    register_public_routes(app, runtime, route_dependencies)
    register_auth_routes(app, runtime, route_dependencies)
    register_fhir_routes(app, runtime, route_dependencies)
    register_patient_email_password_routes(app, runtime, route_dependencies)
    register_logout_route(app, runtime, route_dependencies)
    register_portal_routes(app, runtime, route_dependencies)
    register_activation_routes(app, runtime, route_dependencies)
    register_signup_routes(app, runtime, route_dependencies)
    register_dev_admin_routes(app, runtime, route_dependencies)
    register_carlos_internal_routes(app, runtime)
    if runtime.settings.mycarlos_delivery_enabled:
        register_mycarlos_device_routes(app, runtime)
        register_mycarlos_portal_routes(app, runtime, route_dependencies)
        if runtime.settings.mycarlos_mailbox_enabled:
            from carlos_patient_portal.routes.mycarlos_mailbox import register_device_mailbox_routes

            register_device_mailbox_routes(app, runtime)
            if runtime.settings.mycarlos_approval_enabled:
                from carlos_patient_portal.routes.mycarlos_approval import (
                    register_device_approval_routes,
                )

                register_device_approval_routes(app, runtime)
        if runtime.settings.mycarlos_send_enabled:
            # Sending to the clinic (mycarlos-send/1), behind the deployment's ceiling.
            from carlos_patient_portal.routes.mycarlos_send import (
                register_mycarlos_send_device_routes,
            )

            register_mycarlos_send_device_routes(app, runtime)
        if runtime.settings.mycarlos_availability_enabled:
            # Enrollment, and queueing on each new mailbox copy. Sending needs the dispatch
            # worker, which starts only when the runtime also carries credentials.
            from carlos_patient_portal.routes.mycarlos_availability import (
                register_mycarlos_availability_routes,
            )

            register_mycarlos_availability_routes(app, runtime)
