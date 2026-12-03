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

"""The `mycarlos_mailbox` block of /internal/readiness: the numbers the sending alerts read.

Seeded with FAKE rows only. The block must count the right copies and events, carry no
identifier, stay informational (never make the portal unready), and say "unknown" rather than
"all clear" when it cannot read the numbers.
"""

import json
import time
from datetime import UTC, datetime

from fastapi.testclient import TestClient
from sqlalchemy.exc import OperationalError

from carlos_patient_portal.mailbox import DAY_SECONDS, summarize_mailbox_backlog
from carlos_patient_portal.mailbox_models import (
    MailboxBase,
    MailboxClinic,
    MailboxCopy,
    MailboxEvent,
)
from carlos_patient_portal.models import PatientPortalAccount, PatientPortalMyCarlosDevice
from carlos_patient_portal.routes import public
from tests.test_internal_api import internal_app

HEALTH_TOKEN = "FAKE-health-token-for-readiness-mailbox-tests-0123456789"
HEADERS = {"Authorization": f"Bearer {HEALTH_TOKEN}"}
CLINIC = "clinic-a"
OTHER_CLINIC = "clinic-b"
RECIPIENT = "FAKE-recipient-0001"
KID = "F" * 43
HOUR = 3600


def mailbox_app(**overrides: object):
    values: dict[str, object] = {
        "mycarlos_delivery_enabled": True,
        "mycarlos_mailbox_enabled": True,
        "internal_health_token": HEALTH_TOKEN,
    }
    app = internal_app(**(values | overrides))
    MailboxBase.metadata.create_all(app.state.database_engine)
    return app


def delivery(n: int) -> str:
    return f"00000000-0000-4000-8000-{n:012d}"


def seed(app, now: int) -> list[str]:
    """Copies and events in every state the block distinguishes; returns the identifiers used."""
    with app.state.session_factory() as session, session.begin():
        account = PatientPortalAccount(
            clinic_id=CLINIC,
            demographic_no=6001,
            username="fake.readiness",
            email="fake.readiness@example.test",
            password_hash="FAKE-unused",
            status="active",
        )
        session.add(account)
        session.flush()
        device = PatientPortalMyCarlosDevice(
            account_id=account.id,
            device_key_id=KID,
            ed25519_public_key=b"\x01" * 32,
            x25519_public_key=b"\x02" * 32,
            device_name="FAKE readiness device",
            status="active",
            linked_at=datetime.fromtimestamp(now, tz=UTC),
        )
        session.add(device)
        session.flush()

        def copy(n: int, *, created: int, status: str = "waiting", terminal: int | None = None):
            session.add(
                MailboxCopy(
                    account_id=account.id,
                    device_id=device.id,
                    clinic_id=CLINIC,
                    recipient_id=RECIPIENT,
                    device_key_id=KID,
                    delivery_id=delivery(n),
                    sequence=n,
                    size=49,
                    ciphertext_sha256="a" * 64,
                    body_sha256="b" * 64,
                    created_at=created,
                    expires_at=created + 7 * DAY_SECONDS,
                    status=status,
                    terminal_at=terminal,
                    receipt_sha256="c" * 64 if status == "picked_up" else None,
                )
            )

        # Waiting: a fresh one, one 2 days old, one 6.5 days old (expires within 24 h).
        copy(1, created=now - 10 * 60)
        copy(2, created=now - 2 * DAY_SECONDS)
        copy(3, created=now - 6 * DAY_SECONDS - 12 * HOUR)
        # Waiting but past its expiry half an hour ago: the sweep has not ended it yet.
        copy(8, created=now - 7 * DAY_SECONDS - 30 * 60)
        # Terminal ones: picked up, removed, expired an hour ago, expired two days ago.
        copy(4, created=now - DAY_SECONDS, status="picked_up", terminal=now - HOUR)
        copy(5, created=now - DAY_SECONDS, status="removed", terminal=now - HOUR)
        copy(6, created=now - 7 * DAY_SECONDS - HOUR, status="expired", terminal=now - HOUR)
        copy(7, created=now - 9 * DAY_SECONDS, status="expired", terminal=now - 2 * DAY_SECONDS)

        # Clinic A: events 1-2 collected by CARLOS, 3-4 not. Clinic B: nothing outstanding.
        session.add(MailboxClinic(clinic_id=CLINIC, event_sequence=4, acked_through=2))
        session.add(MailboxClinic(clinic_id=OTHER_CLINIC, event_sequence=1, acked_through=1))

        def event(clinic: str, sequence: int, at: int, n: int):
            session.add(
                MailboxEvent(
                    clinic_id=clinic,
                    sequence=sequence,
                    kind="expired",
                    occurred_at=at,
                    recipient_id=RECIPIENT,
                    device_key_id=KID,
                    delivery_id=delivery(n),
                    payload=b"{}",
                    budget="terminal",
                    charged_bytes=1,
                )
            )

        event(CLINIC, 1, now - 5 * HOUR, 7)
        event(CLINIC, 2, now - 4 * HOUR, 6)
        event(CLINIC, 3, now - 2 * HOUR, 5)
        event(CLINIC, 4, now - HOUR, 4)
        event(OTHER_CLINIC, 1, now - 3 * HOUR, 7)
    return [RECIPIENT, KID, CLINIC, OTHER_CLINIC, *(delivery(n) for n in range(1, 9))]


def test_summary_counts_each_state_once_over_every_clinic() -> None:
    app = mailbox_app()
    now = int(time.time())
    seed(app, now)
    with app.state.session_factory() as session:
        backlog = summarize_mailbox_backlog(session, now=now)

    assert backlog.waiting == 4
    assert backlog.oldest_waiting_created_at == now - 7 * DAY_SECONDS - 30 * 60
    # The copy on its last day only; the one already past its expiry is counted apart.
    assert backlog.expiring_within_24h == 1
    assert backlog.overdue_unswept == 1
    # Only the expiry inside the last day; a removal or a pick-up is not an unpicked expiry.
    assert backlog.expired_unpicked_24h == 1
    # Clinic A's events above its acknowledgement; clinic B's acknowledged one does not count.
    assert backlog.unacked_events == 2
    assert backlog.oldest_unacked_event_at == now - 2 * HOUR


def test_readiness_carries_counts_and_ages_and_no_identifier() -> None:
    app = mailbox_app()
    identifiers = seed(app, int(time.time()))
    response = TestClient(app).get("/internal/readiness", headers=HEADERS)

    assert response.status_code == 200
    assert response.json()["status"] == "ok"
    block = response.json()["mycarlos_mailbox"]
    assert set(block) == {
        "waiting",
        "oldest_waiting_age_seconds",
        "expiring_within_24h",
        "overdue_unswept",
        "expired_unpicked_24h",
        "unacked_events",
        "oldest_unacked_event_age_seconds",
    }
    assert block["waiting"] == 4
    assert block["expiring_within_24h"] == 1
    assert block["overdue_unswept"] == 1
    assert block["expired_unpicked_24h"] == 1
    assert block["unacked_events"] == 2
    oldest = 7 * DAY_SECONDS + 30 * 60
    assert oldest <= block["oldest_waiting_age_seconds"] < oldest + 60
    assert 2 * HOUR <= block["oldest_unacked_event_age_seconds"] < 2 * HOUR + 60
    text = json.dumps(response.json())
    for identifier in identifiers + ["6001", "fake.readiness"]:
        assert identifier not in text


def test_readiness_reports_zeros_and_no_ages_for_an_empty_mailbox() -> None:
    response = TestClient(mailbox_app()).get("/internal/readiness", headers=HEADERS)

    assert response.status_code == 200
    assert response.json()["mycarlos_mailbox"] == {
        "waiting": 0,
        "oldest_waiting_age_seconds": None,
        "expiring_within_24h": 0,
        "overdue_unswept": 0,
        "expired_unpicked_24h": 0,
        "unacked_events": 0,
        "oldest_unacked_event_age_seconds": None,
    }


def test_readiness_has_no_mailbox_block_when_the_mailbox_is_off() -> None:
    app = internal_app(internal_health_token=HEALTH_TOKEN)
    response = TestClient(app).get("/internal/readiness", headers=HEADERS)

    assert response.status_code == 200
    assert "mycarlos_mailbox" not in response.json()


def test_readiness_stays_up_and_says_unknown_when_the_numbers_cannot_be_read(monkeypatch) -> None:
    app = mailbox_app()

    def unreadable(*_args, **_kwargs):
        raise OperationalError("SELECT", {}, Exception("FAKE lock timeout"))

    monkeypatch.setattr(public, "summarize_mailbox_backlog", unreadable)
    response = TestClient(app).get("/internal/readiness", headers=HEADERS)

    assert response.status_code == 200
    assert response.json()["status"] == "ok"
    assert response.json()["mycarlos_mailbox"] is None


def test_readiness_keeps_the_block_during_maintenance() -> None:
    app = mailbox_app(maintenance_mode=True)
    seed(app, int(time.time()))
    response = TestClient(app).get("/internal/readiness", headers=HEADERS)

    assert response.status_code == 503
    assert response.json()["status"] == "maintenance"
    assert response.json()["mycarlos_mailbox"]["waiting"] == 4


def test_readiness_still_requires_the_health_token() -> None:
    app = mailbox_app()
    seed(app, int(time.time()))
    client = TestClient(app)

    for headers in ({}, {"Authorization": "Bearer FAKE-wrong-token-0123456789-0123456789"}):
        response = client.get("/internal/readiness", headers=headers)
        assert response.status_code != 200
        assert "mycarlos_mailbox" not in response.text
