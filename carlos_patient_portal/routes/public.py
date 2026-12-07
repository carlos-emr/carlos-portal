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

"""Public and infrastructure routes: the sign-in shell, liveness, readiness, and metrics.

The `/internal/health/*`, `/internal/readiness`, and `/internal/metrics` routes are excluded from
the OpenAPI schema and gated on the health token; expose them only to trusted infrastructure.
"""

from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from starlette.responses import Response

from carlos_patient_portal.database import (
    DatabaseSchemaMismatchError,
    check_database,
    check_database_schema_current,
)
from carlos_patient_portal.i18n import normalize_locale, portal_text
from carlos_patient_portal.mailbox import summarize_mailbox_backlog
from carlos_patient_portal.models import utc_now
from carlos_patient_portal.runtime import (
    PortalRuntime,
    RouteDependencies,
    function_scoped_database_dependency,
)
from carlos_patient_portal.self_signup import summarize_signup_backlog
from carlos_patient_portal.web_support import (
    NOT_FOUND_DETAIL,
    is_safe_local_redirect,
    request_locale,
    set_locale_cookie,
)


def register_public_routes(
    app: FastAPI,
    runtime: PortalRuntime,
    route_dependencies: RouteDependencies,
) -> None:
    settings = runtime.settings
    get_app_database_session = route_dependencies.get_app_database_session
    require_internal_health_token = route_dependencies.require_internal_health_token
    render_index_response = route_dependencies.render_index_response

    @app.get("/")
    def index(request: Request) -> Response:
        # `?signed_out=idle` is where the signed-in page sends a patient whose session ended for
        # inactivity (#149). A fixed whitelist: the notice is chosen here by the one known reason,
        # and nothing from the query string is ever echoed into the page.
        notice = (
            portal_text(request_locale(request))["signed_out_idle_notice"]
            if request.query_params.get("signed_out") == "idle"
            else None
        )
        return render_index_response(request, notice_message=notice)

    @app.get(
        "/locale/{locale_code}",
        responses={404: {"description": "Locale is not supported."}},
    )
    def select_locale(request: Request, locale_code: str, next: str = "/") -> Response:
        """Persist a display-language choice and return the patient to where they were.

        A GET without a CSRF token is deliberate. The cookie this writes selects strings and a date
        format and nothing else: it carries no identity, grants no access, and changes no stored
        state, so the worst a forged request achieves is showing a patient the wrong language,
        which they can undo with one click. Requiring a token would mean putting a POST form behind
        every header button on pages that are served before any session exists.
        """
        resolved_locale = normalize_locale(locale_code)
        if resolved_locale is None:
            raise HTTPException(status_code=404, detail=NOT_FOUND_DETAIL)
        # Only a local path is ever followed. An absolute URL, a scheme-relative "//evil.example",
        # or a backslash variant would turn a language link into an open redirect.
        destination = next if is_safe_local_redirect(next) else request.url_for("index").path
        response = RedirectResponse(url=destination, status_code=status.HTTP_303_SEE_OTHER)
        set_locale_cookie(response, resolved_locale, settings=settings)
        return response

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/internal/health/db", include_in_schema=False)
    def database_health(
        _: Annotated[None, Depends(require_internal_health_token)],
        session: Annotated[Session, function_scoped_database_dependency(get_app_database_session)],
    ) -> dict[str, str]:
        try:
            check_database(session)
        except SQLAlchemyError as exc:
            # This private health probe is intentionally excluded from the OpenAPI schema.
            raise HTTPException(  # NOSONAR
                status_code=503,
                detail="database unavailable",
            ) from exc
        return {"status": "ok", "database": "ok"}

    def self_signup_backlog(session: Session) -> dict[str, object]:
        """Requests waiting for CARLOS, so a stopped poller is noticed. Counts only, never PHI.

        Informational: a growing backlog never makes the service unready, because taking the
        portal out of rotation would not bring the poller back.
        """
        if not settings.self_signup_enabled:
            return {}
        now = utc_now()
        backlog = summarize_signup_backlog(session, now=now)
        return {
            "self_signup": {
                "pending": backlog.pending,
                "max_pending": settings.self_signup_queue_max_pending,
                "oldest_pending_age_seconds": backlog.oldest_age_seconds(now),
                # Which address the per-client limit counts. "peer_address" behind a reverse
                # proxy means one shared count for every patient (see the startup warning).
                "client_limit_counts": (
                    "trusted_client_ip_header"
                    if settings.trusted_client_ip_header is not None
                    else "peer_address"
                ),
            }
        }

    def mycarlos_mailbox_backlog(session: Session) -> dict[str, object]:
        """Copies waiting for patients and events waiting for CARLOS, for the sending alerts.

        Counts and ages only, never PHI or an identifier. Informational like `self_signup`:
        a backlog never makes the service unready, because taking the portal out of rotation
        would not bring a patient or CARLOS's collector back. Absent when the mailbox is off.
        """
        if not settings.mycarlos_mailbox_enabled:
            return {}
        now = int(utc_now().timestamp())
        try:
            backlog = summarize_mailbox_backlog(session, now=now)
        except SQLAlchemyError:
            # Still informational: the probe stays up and says the numbers could not be read
            # (null), which an alert script must treat as "unknown", never as "all clear".
            session.rollback()
            return {"mycarlos_mailbox": None}
        return {"mycarlos_mailbox": backlog.as_readiness(now)}

    @app.get("/internal/readiness", include_in_schema=False)
    def readiness(
        _: Annotated[None, Depends(require_internal_health_token)],
        session: Annotated[Session, function_scoped_database_dependency(get_app_database_session)],
    ) -> JSONResponse:
        try:
            check_database(session)
        except SQLAlchemyError:
            session.rollback()
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={
                    "status": "unavailable",
                    "database": "unavailable",
                    "schema": "unknown",
                    "maintenance": settings.maintenance_mode,
                },
            )
        try:
            check_database_schema_current(session)
        except (DatabaseSchemaMismatchError, SQLAlchemyError):
            session.rollback()
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={
                    "status": "unavailable",
                    "database": "ok",
                    "schema": "mismatch",
                    "maintenance": settings.maintenance_mode,
                },
            )

        backlog = self_signup_backlog(session) | mycarlos_mailbox_backlog(session)
        if settings.maintenance_mode:
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={
                    "status": "maintenance",
                    "database": "ok",
                    "schema": "ok",
                    "maintenance": True,
                    **backlog,
                },
                headers={"Retry-After": str(settings.maintenance_retry_after_seconds)},
            )
        return JSONResponse(
            content={
                "status": "ok",
                "database": "ok",
                "schema": "ok",
                "maintenance": False,
                **backlog,
            }
        )

    @app.get("/internal/metrics", include_in_schema=False)
    def operational_metrics(
        _: Annotated[None, Depends(require_internal_health_token)],
    ) -> dict[str, object]:
        return runtime.operational_metrics.snapshot()
