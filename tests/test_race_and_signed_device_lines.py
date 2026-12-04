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
"""The race and signed-device answers no other test reaches (FAKE data only).

Each of these lines answers a state that one process holding its lock never makes: a row another
writer added between a check and an insert, or a store step that finds a value invalid after it
wrote. Each test builds that state through the one seam between the two steps, and shows the
accepted neighbour beside it. Every credential-like value comes from the shared test helpers,
never a literal here.

Not here: `mycarlos_availability_dispatch` refusing an outbox row whose subscription is missing.
The outbox's foreign key to the subscription has no ON DELETE, so such a row cannot exist.
"""

from uuid import uuid4

from fastapi.testclient import TestClient
from sqlalchemy import func, select

from carlos_patient_portal import booking_choices, booking_prompts
from carlos_patient_portal import mycarlos_links as links
from carlos_patient_portal.device_identity import LinkRequest
from carlos_patient_portal.models import (
    AUDIT_EVENT_BOOKING_PROMPT_CHOICE,
    AUDIT_OUTCOME_FAILURE,
    PatientPortalBookingPrompt,
    PatientPortalMyCarlosAvailabilitySubscription,
    PatientPortalMyCarlosDevice,
    PatientPortalMyCarlosLinkCode,
)
from carlos_patient_portal.routes import mycarlos_availability
from tests.support import activate_seeded_patient_account, migrated_development_app
from tests.test_booking_choice_races import choice_count, reopen_the_prompt
from tests.test_booking_offered_slots import (
    audit_events,
    only_choice,
    patient_with_offer,
    pick,
)
from tests.test_booking_prompts import PATH, booking_app, headers, prompt_request
from tests.test_mycarlos_availability_routes import A, enrollment, portal, post  # noqa: F401
from tests.test_mycarlos_link_collisions import IDLE, KEY, NOW, issue, make_account, make_session


def unhandled_errors(app) -> int:  # noqa: ANN001
    return app.state.operational_metrics.snapshot()["failures"].get("unhandled_exception", 0)


# ---- booking_prompts: a retry that loses the insert to nothing it can find -----------------------


def test_a_lost_prompt_insert_with_no_prompt_to_return_is_not_swallowed(monkeypatch) -> None:
    app = booking_app()
    client = TestClient(app)
    activate_seeded_patient_account(app, client)
    # Every lookup reads "none", before the insert and after losing it: the operation id is taken,
    # but not by a prompt this request can return. That is not a retry, so the error goes up.
    lookups: list[str] = []

    def nothing(_session, *, clinic_id, operation_id):  # noqa: ANN001, ANN202
        lookups.append(operation_id)

    monkeypatch.setattr(booking_prompts, "_prompt_for_operation", nothing)

    first = client.post(PATH, headers=headers(), json=prompt_request())
    assert first.status_code == 201
    errors_before = unhandled_errors(app)
    lost = client.post(PATH, headers=headers(), json=prompt_request())

    # Not answered as a retry (201 with created False): the portal's unhandled-error answer.
    assert lost.status_code == 500
    assert "id" not in lost.text
    assert unhandled_errors(app) == errors_before + 1
    # One lookup for the first request; two for the second, before and after the lost insert.
    assert len(lookups) == 3
    with app.state.session_factory() as session:
        stored = list(session.scalars(select(PatientPortalBookingPrompt.id)))
    assert stored == [first.json()["id"]]


# ---- booking_choices: a pick that loses the pending-choice index ---------------------------------


def test_a_pick_that_loses_the_pending_index_to_an_unlocked_writer_is_unavailable(
    monkeypatch,
) -> None:
    app, patient, prompt_id = patient_with_offer()
    assert pick(app, patient, prompt_id).status_code == 303
    reopen_the_prompt(app, prompt_id)
    # A writer that did not take the prompt lock: its check saw no pending pick, so only the
    # database's one-pending-pick index stops the second insert.
    monkeypatch.setattr(booking_choices, "_pending_choice", lambda *_a, **_k: None)

    other = pick(app, patient, prompt_id, "carlos:slot:2")

    assert other.status_code == 409
    # A slot refusal is a 409 too: the audit reason says it is the "no longer open" answer
    # (agent 1's review of #181).
    refusals = [
        event.reason
        for event in audit_events(app, AUDIT_EVENT_BOOKING_PROMPT_CHOICE)
        if event.outcome == AUDIT_OUTCOME_FAILURE
    ]
    assert refusals == ["prompt_closed"]
    assert choice_count(app) == 1
    assert only_choice(app).state == "pending"
    assert only_choice(app).slot_id != "carlos:slot:2"


# ---- mycarlos_links: the same device key linked between the check and the insert -----------------


def link_request(link_id: str, code: str, label: str) -> LinkRequest:
    return LinkRequest(
        link_id=link_id,
        code=code,
        device_name=f"FAKE device {label}",
        x25519_public_key=label.encode() * 32,
        ed25519_public_key=label.encode().upper() * 32,
        device_key_id=label * 43,
        assertion_id="FAKE-assertion",
        assertion_expires_at=1_900_000_000,
    )


def test_a_device_key_linked_by_a_concurrent_request_is_device_exists_and_the_code_stays(
    monkeypatch,
) -> None:
    app = migrated_development_app()
    with app.state.session_factory() as session, session.begin():
        account_id = make_account(session, 1)
        issued = issue(session, account_id, make_session(session, account_id))
    real_recipient = links.recipient_id_for

    def recipient_then_concurrent_link(session, account):
        # The one step between the "already linked?" read and the insert: a concurrent request
        # links the same key here.
        recipient = real_recipient(session, account)
        session.add(
            PatientPortalMyCarlosDevice(
                account_id=account,
                device_key_id="a" * 43,
                x25519_public_key=b"\x05" * 32,
                ed25519_public_key=b"\x06" * 32,
                device_name="FAKE concurrent device",
                status="active",
                linked_at=NOW,
            )
        )
        session.flush()
        return recipient

    with app.state.session_factory() as session, session.begin():
        monkeypatch.setattr(links, "recipient_id_for", recipient_then_concurrent_link)
        raced = links.link_device(
            session,
            link_request(issued.link_id, issued.code, "a"),
            key=KEY,
            idle_timeout=IDLE,
            now=NOW,
        )
        assert raced.code == links.LINK_RESULT_DEVICE_EXISTS
        assert raced.account_id == account_id and raced.device is None
        # The code was not used up by the device that lost.
        link = session.scalar(select(PatientPortalMyCarlosLinkCode))
        assert (link.status, link.used_at, link.device_id) == ("pending", None, None)

        # The neighbour: a new key with the same code links.
        monkeypatch.setattr(links, "recipient_id_for", real_recipient)
        linked = links.link_device(
            session,
            link_request(issued.link_id, issued.code, "b"),
            key=KEY,
            idle_timeout=IDLE,
            now=NOW,
        )
        assert linked.code == links.LINK_RESULT_LINKED
        keys = session.scalars(
            select(PatientPortalMyCarlosDevice.device_key_id).order_by(
                PatientPortalMyCarlosDevice.id
            )
        )
        assert list(keys) == ["a" * 43, "b" * 43]


# ---- routes/mycarlos_availability: a signed request whose store step is not a valid value --------


def test_an_availability_error_inside_a_signed_request_is_an_invalid_enrollment_and_rolls_back(
    portal,  # noqa: F811 (the imported fixture)
    monkeypatch,
) -> None:
    app, client = portal
    real_enroll = mycarlos_availability.enroll

    def enroll_then_invalid(session, owner, request):
        # The row is written, then a value turns out not to be valid: the answer is the
        # enrollment refusal, and the transaction that wrote the row does not commit.
        real_enroll(session, owner, request)
        session.flush()
        raise mycarlos_availability.AvailabilityError("invalid_subscription")

    monkeypatch.setattr(mycarlos_availability, "enroll", enroll_then_invalid)
    refused = post(client, A, enrollment(destination_id=str(uuid4())))

    assert (refused.status_code, refused.json()) == (400, {"code": "invalid_enrollment"})
    with app.state.session_factory() as session:
        count = select(func.count()).select_from(PatientPortalMyCarlosAvailabilitySubscription)
        assert session.scalar(count) == 0

    # The neighbour: the same signed request with the real store step is enrolled.
    monkeypatch.setattr(mycarlos_availability, "enroll", real_enroll)
    assert post(client, A, enrollment(destination_id=str(uuid4()))).status_code == 201
