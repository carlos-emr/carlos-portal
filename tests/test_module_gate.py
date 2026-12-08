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

"""The module inventory and the router gate (carlos_patient_portal.modules).

Three layers, from the cheapest to the acceptance test:
- the inventory: every route the portal can register is classified, by handler, and every module
  route that faces a patient or a device is gated;
- the gate: with a module off its routes answer `Match.NONE` for every method and slash form, the
  switches are read once per request, and a reader that fails turns modules off, never a 500;
- the byte test: with a module off, each of its routes answers exactly what the same path answers
  on an app where that route was never registered (status, headers, body), outside development;
- links: `url_for` still builds an off module's paths, so pages that stay on still render.
"""

import logging
import re

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from starlette.routing import Match, Mount, Route

from carlos_patient_portal import main
from carlos_patient_portal.modules import (
    ALWAYS_ON,
    GATED_ROUTE_ATTRIBUTE,
    ROUTE_MODULES,
    SHARED_ROUTE_MODULES,
    SWITCHES_SCOPE_KEY,
    PortalModule,
    all_modules_on,
    is_gated,
    route_key,
)
from tests.support import DEV_ADMIN_TOKEN, browser_sign_in_seeded_patient, production_settings
from tests.test_internal_api import internal_app
from tests.test_payment_requests import payment_app

# Every flag that registers routes, so nothing escapes the inventory.
EVERY_MODULE_FLAG = {
    "self_signup_enabled": True,
    "mycarlos_delivery_enabled": True,
    "mycarlos_mailbox_enabled": True,
    "mycarlos_approval_enabled": True,
    "mycarlos_availability_enabled": True,
}
# The modules that own no route yet (modules.py, above ROUTE_MODULES).
ROUTELESS_MODULES = {
    PortalModule.PATIENT_SEND_REQUESTED,
    PortalModule.PATIENT_SEND_ANY_TIME,
    PortalModule.DOCUMENTS_TILE,
}
METHODS = ("GET", "POST", "HEAD", "OPTIONS", "PUT", "DELETE")
HOST = "https://portal.example.test"


def every_route_app():
    """Development (so FastAPI's docs and the development admin are registered too), the internal
    API and every module flag: the most routes the portal can ever have."""
    return internal_app(
        enable_dev_admin=True,
        dev_admin_token=DEV_ADMIN_TOKEN,
        public_base_url=HOST,
        **EVERY_MODULE_FLAG,
    )


def off(*modules):
    """A reader with the given modules off and every other on."""
    switches = {**all_modules_on(), **dict.fromkeys(modules, False)}
    return lambda: switches


def off_with(route, module):
    """Whether turning off this one module turns the route off: it is the route's own module and
    no module it is shared with (modules.SHARED_ROUTE_MODULES), all still on, keeps it served."""
    return getattr(route, GATED_ROUTE_ATTRIBUTE, None) == module and not SHARED_ROUTE_MODULES.get(
        route_key(route)
    )


def concrete(path, value="1"):
    return re.sub(r"\{[^}]+\}", value, path)


def scope_for(path, method):
    return {"type": "http", "path": path, "root_path": "", "method": method, "state": {}}


def match_of(route, path, method):
    return route.matches(scope_for(path, method))[0]


# ---------------------------------------------------------------------------------------------
# The inventory


def test_every_route_is_classified_by_handler_and_no_entry_is_stale():
    app = every_route_app()
    registered = {route_key(route) for route in app.router.routes}

    assert sorted(registered - set(ROUTE_MODULES)) == [], "classify these routes in ROUTE_MODULES"
    assert sorted(set(ROUTE_MODULES) - registered) == [], "these entries name no route any more"
    assert len(registered) == len(app.router.routes), "two routes share one handler key"


def test_every_entry_names_a_module_or_always_on():
    assert set(ROUTE_MODULES.values()) <= {ALWAYS_ON, *PortalModule}


def test_only_route_types_the_gate_was_written_for_are_registered():
    """A websocket route, another mount or a mounted sub-app must be classified on purpose first:
    the routes inside a sub-app would not be gated one by one."""
    for route in every_route_app().router.routes:
        if isinstance(route, Mount):
            assert route.path == "/static"
        else:
            assert type(route) in (APIRoute, Route), f"{type(route).__name__} {route.path}"
            if type(route) is Route:
                assert route.endpoint.__module__ == "fastapi.applications", route.path


def test_every_patient_or_device_route_of_a_module_is_gated_and_nothing_else_is():
    for route in every_route_app().router.routes:
        module = ROUTE_MODULES[route_key(route)]
        gated = getattr(route, GATED_ROUTE_ATTRIBUTE, None)
        if is_gated(module, route):
            assert gated == module, route.path
        else:
            assert gated is None, route.path
            assert module == ALWAYS_ON or route.path.startswith("/internal/"), route.path


def test_the_design_examples_are_classified_where_the_design_puts_them():
    """The routes that do not follow their module's path (design §2)."""
    by_path = {
        (route.path, method): ROUTE_MODULES[route_key(route)]
        for route in every_route_app().router.routes
        if not isinstance(route, Mount)
        for method in route.methods or ()
    }
    assert by_path[("/fhir/DocumentReference", "GET")] == PortalModule.DOCUMENT_PASSWORDS
    assert by_path[("/fhir/Patient", "GET")] == ALWAYS_ON
    path = "/portal/account/mycarlos/devices/{device_key_id}/remove"
    assert by_path[(path, "POST")] == PortalModule.MYCARLOS_LINK_PICKUP
    path = "/internal/carlos/patients/{demographic_no}/booking-eligibility"
    assert by_path[(path, "GET")] == PortalModule.CLINIC_MESSAGES
    assert by_path[("/portal/messages/{prompt_id}/choice", "POST")] == PortalModule.SELF_BOOKING
    assert by_path[("/portal/account", "GET")] == ALWAYS_ON
    assert by_path[("/auth/login", "POST")] == ALWAYS_ON


# ---------------------------------------------------------------------------------------------
# The gate


@pytest.fixture(scope="module")
def gate_app():
    return every_route_app()


def golden_matches(app):
    """For every route: how it matches its own path, each method, both slash forms."""
    answers = {}
    for route in app.router.routes:
        if isinstance(route, Mount):
            continue
        for path in (concrete(route.path), concrete(route.path) + "/"):
            for method in METHODS:
                answers[(route_key(route), path, method)] = match_of(route, path, method)
    return answers


@pytest.mark.parametrize("module", list(PortalModule))
def test_an_off_module_matches_nothing_and_every_other_route_is_untouched(gate_app, module):
    gate_app.state.module_switch_reader = all_modules_on
    on = golden_matches(gate_app)
    gate_app.state.module_switch_reader = off(module)
    try:
        now = golden_matches(gate_app)
    finally:
        gate_app.state.module_switch_reader = all_modules_on
    routes = {route_key(route): route for route in gate_app.router.routes}
    for key, answer in now.items():
        route = routes[key[0]]
        if off_with(route, module):
            assert answer is Match.NONE, key
        else:
            assert answer is on[key], key


def test_the_gate_changes_nothing_while_every_module_is_on(gate_app):
    """The ungated match of each route, compared with a fresh app (the reader says all on)."""
    gate_app.state.module_switch_reader = all_modules_on
    assert golden_matches(gate_app) == golden_matches(every_route_app())
    assert any(answer is Match.FULL for answer in golden_matches(gate_app).values()), (
        "the golden list is not empty"
    )


def test_the_switches_are_read_once_per_request(gate_app):
    calls = []

    def counting():
        calls.append(1)
        return all_modules_on()

    gate_app.state.module_switch_reader = counting
    try:
        # An unknown path with a trailing slash: every route's matches(), then the redirect_slashes
        # pass, then the locale helper on the 404 page.
        response = TestClient(gate_app, base_url=HOST).get("/portal/zz-unknown/")
    finally:
        gate_app.state.module_switch_reader = all_modules_on
    assert response.status_code == 404
    assert len(calls) == 1


def test_a_cached_answer_is_kept_on_the_scope(gate_app):
    # The messages list serves payment requests too: both off take it off.
    gate_app.state.module_switch_reader = off(
        PortalModule.CLINIC_MESSAGES, PortalModule.PAYMENT_REQUESTS
    )
    try:
        route = next(
            r for r in gate_app.router.routes if route_key(r) == "routes.portal:portal_messages"
        )
        scope = scope_for("/portal/messages", "GET")
        assert route.matches(scope)[0] is Match.NONE
        assert scope["state"][SWITCHES_SCOPE_KEY][PortalModule.CLINIC_MESSAGES] is False
        gate_app.state.module_switch_reader = all_modules_on  # a flip mid-request is not seen
        assert route.matches(scope)[0] is Match.NONE
    finally:
        gate_app.state.module_switch_reader = all_modules_on


@pytest.mark.parametrize(
    "reader",
    [
        pytest.param(lambda: 1 / 0, id="raises"),
        pytest.param(
            lambda: {**all_modules_on(), PortalModule.CLINIC_MESSAGES: "yes"}, id="not-bool"
        ),
        pytest.param(lambda: None, id="no-answer"),
    ],
)
def test_a_failing_reader_turns_every_module_off_and_logs_once(gate_app, caplog, reader):
    def logged():
        return len([r for r in caplog.records if r.name == "carlos_patient_portal.modules"])

    gate_app.state.module_switch_reader = reader
    try:
        with caplog.at_level(logging.ERROR, logger="carlos_patient_portal.modules"):
            response = TestClient(gate_app, base_url=HOST).get("/portal/messages")
            after_gated = logged()
            # /health may match before any gated route is asked, so it may read nothing at all.
            always_on = TestClient(gate_app, base_url=HOST).get("/health")
    finally:
        gate_app.state.module_switch_reader = all_modules_on
    assert response.status_code == 404
    assert after_gated == 1
    assert always_on.status_code == 200
    assert logged() <= 2


def test_a_module_missing_from_the_answer_is_off(gate_app):
    switches = all_modules_on()
    gate_app.state.module_switch_reader = lambda: {
        k: v for k, v in switches.items() if k != PortalModule.HELP_CONTACT
    }
    try:
        route = next(
            r for r in gate_app.router.routes if route_key(r) == "routes.portal:portal_help"
        )
        assert match_of(route, "/portal/help", "GET") is Match.NONE
    finally:
        gate_app.state.module_switch_reader = all_modules_on


# ---------------------------------------------------------------------------------------------
# The byte test: an off route answers exactly what a never-registered one does


def production_app():
    return main.create_app(
        production_settings(
            global_rate_limit_max_requests=10000,
            auth_rate_limit_max_requests=100,
            **EVERY_MODULE_FLAG,
        )
    )


def comparable(response):
    """Everything a caller sees, but the per-request id (two identical requests differ there)."""
    headers = sorted((k, v) for k, v in response.headers.multi_items() if k != "x-request-id")
    return response.status_code, headers, response.content


def variants(route):
    paths = {concrete(route.path), concrete(route.path, "0")}  # a bad path parameter too
    for path in sorted(paths):
        for slash in ("", "/"):
            for method in ("GET", "POST", "HEAD", "OPTIONS"):
                for accept in ("text/html", "application/json"):
                    yield method, path + slash, {"accept": accept}


@pytest.mark.parametrize("module", [m for m in PortalModule if m != PortalModule.DOCUMENTS_TILE])
def test_an_off_route_answers_exactly_like_a_never_registered_one(module):
    gated_app = production_app()
    gated_app.state.module_switch_reader = off(module)
    unknown_app = production_app()
    owned = [r for r in gated_app.router.routes if off_with(r, module)]
    unknown_app.router.routes[:] = [r for r in unknown_app.router.routes if not off_with(r, module)]
    if module in (PortalModule.PATIENT_SEND_REQUESTED, PortalModule.PATIENT_SEND_ANY_TIME):
        assert owned == [], "a send route exists now: drop this exception"
        return
    assert owned, f"{module} gates no route"
    gated = TestClient(gated_app, base_url=HOST, follow_redirects=False)
    unknown = TestClient(unknown_app, base_url=HOST, follow_redirects=False)
    compared = set()
    for route in owned:
        for method, path, headers in variants(route):
            answer = gated.request(method, path, headers=headers)
            expected = unknown.request(method, path, headers=headers)
            assert answer.status_code == 404, (method, path)
            assert comparable(answer) == comparable(expected), (method, path, headers)
            compared.add(answer.headers["content-type"].split(";")[0])
    # Each module's answers come in the media types its paths use; across modules, all three.
    assert compared


def odd_forms(path):
    """The same path spelled the ways a caller might try to slip past a prefix check."""
    head, _, tail = path.rpartition("/")
    yield path.upper()  # routing is case-sensitive: matches nothing either way
    yield path.replace("/", "//", 2)  # a doubled slash inside the path
    yield f"{head}%2F{tail}"  # an encoded last slash
    yield f"{head}%2f{tail}"


@pytest.mark.parametrize("module", [m for m in PortalModule if m != PortalModule.DOCUMENTS_TILE])
def test_an_off_route_spelled_oddly_answers_like_a_never_registered_one(module):
    # Pins the claim if path-normalising middleware is ever added in front of the router.
    gated_app = production_app()
    gated_app.state.module_switch_reader = off(module)
    unknown_app = production_app()
    owned = [r for r in gated_app.router.routes if off_with(r, module)]
    unknown_app.router.routes[:] = [r for r in unknown_app.router.routes if not off_with(r, module)]
    gated = TestClient(gated_app, base_url=HOST, follow_redirects=False)
    unknown = TestClient(unknown_app, base_url=HOST, follow_redirects=False)
    for route in owned:
        for path in odd_forms(concrete(route.path)):
            for method in sorted(route.methods or {"GET"}):
                answer = gated.request(method, path, headers={"accept": "application/json"})
                expected = unknown.request(method, path, headers={"accept": "application/json"})
                assert comparable(answer) == comparable(expected), (method, path)


def test_the_byte_test_sees_all_three_media_types():
    """The HTML notice, the JSON detail and the FHIR OperationOutcome, from off routes."""
    seen = set()
    for module in (PortalModule.CLINIC_MESSAGES, PortalModule.DOCUMENT_PASSWORDS):
        app = production_app()
        app.state.module_switch_reader = off(module)
        client = TestClient(app, base_url=HOST, follow_redirects=False)
        for path, accept in (
            # One message's page: the list itself stays on for the payment requests.
            ("/portal/messages/1", "text/html"),
            ("/api/patient/email-passwords", "application/json"),
            ("/fhir/DocumentReference", "application/fhir+json"),
        ):
            response = client.get(path, headers={"accept": accept})
            if response.status_code == 404:
                seen.add(response.headers["content-type"].split(";")[0])
    assert seen == {"text/html", "application/json", "application/fhir+json"}


@pytest.mark.parametrize(
    ("switched_off", "served"),
    [
        ((PortalModule.CLINIC_MESSAGES,), True),
        ((PortalModule.PAYMENT_REQUESTS,), True),
        ((PortalModule.CLINIC_MESSAGES, PortalModule.PAYMENT_REQUESTS), False),
    ],
)
def test_a_shared_route_is_off_only_when_every_module_it_serves_is(gate_app, switched_off, served):
    assert SHARED_ROUTE_MODULES, "no shared route left: drop this test"
    routes = [r for r in gate_app.router.routes if route_key(r) in SHARED_ROUTE_MODULES]
    assert {route_key(r) for r in routes} == set(SHARED_ROUTE_MODULES)
    gate_app.state.module_switch_reader = off(*switched_off)
    try:
        for route in routes:
            answer = match_of(route, concrete(route.path), "GET")
            assert (answer is Match.FULL) is served, (route.path, switched_off)
    finally:
        gate_app.state.module_switch_reader = all_modules_on


def test_a_module_switched_back_on_answers_again():
    app = production_app()
    client = TestClient(app, base_url=HOST, follow_redirects=False)
    app.state.module_switch_reader = off(
        PortalModule.CLINIC_MESSAGES, PortalModule.PAYMENT_REQUESTS
    )
    assert client.get("/portal/messages").status_code == 404
    app.state.module_switch_reader = all_modules_on
    # Unauthenticated: the page's own answer, the redirect to sign in, not the router's 404 (and
    # not an error, which "anything but 404" would have let through).
    answer = client.get("/portal/messages")
    assert answer.status_code == 303
    assert answer.headers["location"] == "/"


# ---------------------------------------------------------------------------------------------
# Links (url_for)


def every_link(app):
    """The path `url_for` builds for every named route, by handler (every parameter is "1")."""
    return {
        route_key(route): str(
            app.url_path_for(route.name, **dict.fromkeys(route.param_convertors, "1"))
        )
        for route in app.router.routes
        if isinstance(route, Route) and route.name
    }


@pytest.mark.parametrize("module", list(PortalModule))
def test_links_to_an_off_module_are_built_as_when_it_is_on(gate_app, module):
    """`url_for` goes through each route's `url_path_for`, never `matches()`: a page that stays on
    and links to an off module's route still renders (hiding that link is the page's job), instead
    of raising NoMatchFound, which would be a 500."""
    gate_app.state.module_switch_reader = all_modules_on
    on = every_link(gate_app)
    gate_app.state.module_switch_reader = off(module)
    try:
        now = every_link(gate_app)
    finally:
        gate_app.state.module_switch_reader = all_modules_on
    assert now == on
    gated = {
        route_key(r)
        for r in gate_app.router.routes
        if getattr(r, GATED_ROUTE_ATTRIBUTE, None) == module
    }
    if module in ROUTELESS_MODULES:
        # Nothing of its own to link yet (modules.py, above ROUTE_MODULES): unchanged links suffice.
        assert not gated
    else:
        assert gated & now.keys(), f"no named route of {module} was linked"


@pytest.mark.parametrize("module", list(PortalModule))
def test_the_signed_in_dashboard_renders_with_any_one_module_off(module):
    """The dashboard is always on and its template links to the modules with `url_for`."""
    # The myCarlos flags need a valid public base, as every_route_app gives them.
    app = payment_app(public_base_url=HOST, **EVERY_MODULE_FLAG)
    # A public base narrows the allowed hosts to its own, so the client must use it.
    patient = TestClient(app, base_url=HOST)
    browser_sign_in_seeded_patient(app, patient)
    app.state.module_switch_reader = off(module)

    dashboard = patient.get("/portal")

    assert dashboard.status_code == 200
    assert "<html" in dashboard.text
