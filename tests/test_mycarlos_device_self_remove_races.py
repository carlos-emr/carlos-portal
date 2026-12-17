"""The app's Unlink when something changes between its signature check and the row lock.

The route checks the device's assertion, spends it, and only then locks the account and the device
to remove it. Whatever happens in that gap is decided by what the lock finds: an account no longer
active or a device no longer there is the generic 404, and a device removed in the meantime is told
`device_removed`. Each change is made in its own committed transaction right after the assertion
is spent, as another request would. FAKE account, device and keys; an in-memory database.
"""

from datetime import UTC, datetime

import pytest
from sqlalchemy import delete

from carlos_patient_portal.auth import set_patient_account_access
from carlos_patient_portal.models import (
    ACCOUNT_STATUS_DISABLED,
    MYCARLOS_REMOVED_BY_STAFF,
    PatientPortalAccount,
    PatientPortalMyCarlosDevice,
)
from carlos_patient_portal.mycarlos_devices import remove_device
from carlos_patient_portal.routes import mycarlos as mycarlos_routes
from tests.test_link_lifecycle_routes import NOW, native_portal
from tests.test_mycarlos_device_self_remove import KID, REMOVE, device, feed, removals, signed


def change_after_the_check(monkeypatch, app, change) -> None:  # noqa: ANN001
    """Run `change(session, account_id)` in its own transaction once the assertion is spent."""
    spend = mycarlos_routes.consume_device_assertion

    def spend_then_change(session_factory, principal, *, now):  # noqa: ANN001, ANN202
        spend(session_factory, principal, now=now)
        with app.state.session_factory() as session, session.begin():
            change(session, principal.account_id)

    monkeypatch.setattr(mycarlos_routes, "consume_device_assertion", spend_then_change)


def disable_account(session, account_id) -> None:  # noqa: ANN001
    # As staff disable it: the status with its own record of who, when and why.
    account = set_patient_account_access(
        session,
        account_id,
        "FAKE Staff",
        enabled=False,
        clinic_id=session.get(PatientPortalAccount, account_id).clinic_id,
        reason="FAKE reason",
    )
    assert account.status == ACCOUNT_STATUS_DISABLED


def delete_device_row(session, account_id) -> None:  # noqa: ANN001
    session.execute(
        delete(PatientPortalMyCarlosDevice).where(
            PatientPortalMyCarlosDevice.account_id == account_id,
            PatientPortalMyCarlosDevice.device_key_id == KID,
        )
    )


@pytest.mark.parametrize(
    "change", [disable_account, delete_device_row], ids=["account-disabled", "device-gone"]
)
def test_an_account_disabled_or_a_device_gone_in_the_gap_is_not_found_and_tells_nobody(
    monkeypatch, change
) -> None:  # noqa: ANN001
    app, client, _proxy, _account_id = native_portal(mycarlos_mailbox_enabled=True)
    change_after_the_check(monkeypatch, app, change)

    result = client.post(REMOVE, headers=signed())

    assert result.status_code == 404, result.text
    assert result.json() == {"detail": "not found"}
    if change is disable_account:
        # The device is left as it was: the account's own state decides, not this request.
        assert device(app).status == "active"
    else:
        assert device(app) is None
    assert feed(app) == []
    assert removals(app) == []


def test_a_device_removed_by_staff_in_the_gap_is_told_so_and_the_clinic_hears_once(
    monkeypatch,
) -> None:  # noqa: ANN001
    app, client, _proxy, _account_id = native_portal(mycarlos_mailbox_enabled=True)

    def staff_remove(session, account_id) -> None:  # noqa: ANN001
        removed = remove_device(
            session,
            account_id=account_id,
            device_key_id=KID,
            removed_by=MYCARLOS_REMOVED_BY_STAFF,
            now=datetime.fromtimestamp(NOW, tz=UTC),
        )
        assert removed is not None and removed[1] is True

    change_after_the_check(monkeypatch, app, staff_remove)

    result = client.post(REMOVE, headers=signed())

    assert result.status_code == 403, result.text
    assert result.json() == {"code": "device_removed"}
    # Staff's removal stands as staff's, with its one feed event; the app's call adds nothing.
    assert device(app).removed_by == MYCARLOS_REMOVED_BY_STAFF
    assert feed(app) == [("device_removed", KID, None)]
    assert removals(app) == []


def test_with_nothing_in_the_gap_the_same_hook_lets_the_removal_through(monkeypatch) -> None:  # noqa: ANN001
    # Control: the hook itself changes nothing, so the refusals above come from their changes.
    app, client, _proxy, _account_id = native_portal(mycarlos_mailbox_enabled=True)
    change_after_the_check(monkeypatch, app, lambda session, account_id: None)

    result = client.post(REMOVE, headers=signed())

    assert result.status_code == 200, result.text
    assert device(app).removed_by == "patient"
    assert feed(app) == [("device_removed", KID, None)]
    assert len(removals(app)) == 1
