"""The request limiter's second tier: one bucket per IPv6 network, and one key per client (#208)."""

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from starlette.requests import Request

from carlos_patient_portal import main
from carlos_patient_portal.runtime import CLIENT_NETWORK_BUDGET_FACTOR
from carlos_patient_portal.web_support import (
    get_request_client_network,
    get_request_client_reference,
)
from tests.support import (
    RecordingPortalEmailSender,
    RecordingPortalSmsSender,
    development_settings,
)

GLOBAL_BUDGET = 2
NETWORK_BUDGET = GLOBAL_BUDGET * CLIENT_NETWORK_BUDGET_FACTOR
UNCLASSIFIED = "/auth/FAKE-unclassified"


def limited_app(**overrides):
    return main.create_app(
        development_settings(
            **{
                "database_url": "sqlite+pysqlite:///:memory:",
                "global_rate_limit_max_requests": GLOBAL_BUDGET,
                "auth_rate_limit_max_requests": GLOBAL_BUDGET,
                "mycarlos_delivery_enabled": False,
                "mycarlos_mailbox_enabled": False,
                **overrides,
            }
        ),
        email_sender=RecordingPortalEmailSender(),
        sms_sender=RecordingPortalSmsSender(),
    )


def status_from(app, address: str, path: str = UNCLASSIFIED, *, method: str = "get") -> int:
    # A new client per request: every call arrives from a different address, as an attacker's
    # rotation through a /64 would.
    client = TestClient(app, client=(address, 50000), raise_server_exceptions=False)
    return getattr(client, method)(path).status_code


def spend_the_network_budget(app, network_prefix: str, path: str = UNCLASSIFIED, **kwargs) -> None:
    for host in range(1, NETWORK_BUDGET + 1):
        assert status_from(app, f"{network_prefix}::{host:x}", path, **kwargs) != 429, host


def test_rotating_through_one_ipv6_network_is_limited_for_the_whole_network():
    app = limited_app()

    spend_the_network_budget(app, "2001:db8:1:2")

    assert status_from(app, "2001:db8:1:2::ffff") == 429
    # Control: the same request from another /64 is not throttled by that network's bucket.
    assert status_from(app, "2001:db8:1:3::1") != 429


def test_a_prefix_of_128_turns_the_network_tier_off():
    app = limited_app(client_ipv6_prefix=128)

    spend_the_network_budget(app, "2001:db8:1:2")

    assert status_from(app, "2001:db8:1:2::ffff") != 429


def test_the_network_prefix_is_the_configured_one():
    app = limited_app(client_ipv6_prefix=56)

    spend_the_network_budget(app, "2001:db8:1:2")

    # A different /64, in the same /56, shares the bucket; another /56 does not.
    assert status_from(app, "2001:db8:1:3::1") == 429
    assert status_from(app, "2001:db8:2:2::1") != 429


def test_one_address_keeps_its_own_smaller_budget():
    app = limited_app()

    first_statuses = [status_from(app, "2001:db8:1:2::1") for _ in range(GLOBAL_BUDGET + 1)]

    assert 429 not in first_statuses[:GLOBAL_BUDGET]
    assert first_statuses[-1] == 429
    # Control: the neighbour address is not affected by that address's own bucket.
    assert status_from(app, "2001:db8:1:2::2") != 429


def test_the_login_flow_has_its_own_network_bucket_beside_the_coarse_one():
    app = limited_app()

    spend_the_network_budget(app, "2001:db8:1:2", "/auth/login", method="post")

    assert status_from(app, "2001:db8:1:2::ffff", "/auth/login", method="post") == 429
    # The login network budget is its own: the coarse bucket of that network is untouched.
    assert status_from(app, "2001:db8:1:2::ffff") != 429


def test_ipv4_clients_have_no_network_tier():
    app = limited_app()

    statuses = [status_from(app, f"192.0.2.{host}") for host in range(1, NETWORK_BUDGET + 3)]

    assert 429 not in statuses


def test_an_ipv4_client_is_one_client_however_the_listener_reports_it():
    app = limited_app(global_rate_limit_max_requests=1)

    assert status_from(app, "192.0.2.10") != 429
    # The dual-stack spelling of the same client shares its bucket.
    assert status_from(app, "::ffff:192.0.2.10") == 429
    assert status_from(app, "192.0.2.11") != 429


def request_from(host: str | None, headers: dict[str, str] | None = None) -> Request:
    return Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/",
            "headers": [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()],
            "client": None if host is None else (host, 1234),
        }
    )


@pytest.mark.parametrize(
    ("host", "reference", "network"),
    [
        (
            "2001:db8:1:2:aaaa:bbbb:cccc:dddd",
            "2001:db8:1:2:aaaa:bbbb:cccc:dddd",
            "2001:db8:1:2::/64",
        ),
        ("2001:DB8:1:2::1", "2001:db8:1:2::1", "2001:db8:1:2::/64"),
        ("::ffff:192.0.2.10", "192.0.2.10", "192.0.2.10"),
        ("192.0.2.10", "192.0.2.10", "192.0.2.10"),
        ("testclient", "testclient", "testclient"),
        (None, "unknown", "unknown"),
    ],
)
def test_client_reference_and_network_forms(host, reference, network):
    settings = development_settings()
    request = request_from(host)

    assert get_request_client_reference(request, settings) == reference
    assert get_request_client_network(request, settings) == network


def test_a_trusted_proxy_header_is_masked_like_the_peer_address():
    settings = development_settings(
        trusted_client_ip_header="x-forwarded-for", trusted_proxy_cidrs="192.0.2.1/32"
    )
    request = request_from("192.0.2.1", {"X-Forwarded-For": "2001:db8:9:9:1:2:3:4"})

    assert get_request_client_reference(request, settings) == "2001:db8:9:9:1:2:3:4"
    assert get_request_client_network(request, settings) == "2001:db8:9:9::/64"


@pytest.mark.parametrize("prefix", [0, 47, 129])
def test_a_prefix_outside_48_to_128_is_refused(prefix):
    with pytest.raises(ValidationError, match="client_ipv6_prefix"):
        development_settings(client_ipv6_prefix=prefix)
