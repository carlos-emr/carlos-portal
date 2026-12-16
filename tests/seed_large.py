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

"""A large-data FAKE seed: one patient with years of portal history (carlos-portal#253).

Layout problems that only show with real volumes (long lists, long names, years of history) go
unnoticed with the few rows the other seeds make. This gives one signed-up patient:

- 520 clinic messages (booking prompts) over two years: unread ones, read ones, declined ones,
  and withdrawn ones the patient no longer sees. None offers times to pick, so none is "Needs
  action" (only open payment requests are); the unit tests cover a prompt that is;
- 48 payment requests: open (unread and read), paid, withdrawn, and expired;
- 320 email passwords from 120 senders;
- 8 myCarlos devices, 6 linked and 2 removed;
- long names and labels in every portal language's script, and long words with no break points.

Everything is FAKE and deterministic: the same rows every run, dated from the day it runs so the
patient can still see them. It is idempotent: a patient already seeded is left as it is.

Against the development database (the account the browser seed makes, unless named):

    python tests/seed_large.py [username]

tests/serve_large_browser.py calls `seed_large` on an in-memory portal for the browser check.
"""

from __future__ import annotations

import base64
import hashlib
import sys
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from carlos_patient_portal.credentials import validate_username
from carlos_patient_portal.models import (
    BOOKING_PROMPT_APPOINTMENT_TYPES,
    BOOKING_PROMPT_STATUS_DECLINED_ALL,
    BOOKING_PROMPT_STATUS_READ,
    BOOKING_PROMPT_STATUS_SENT,
    BOOKING_PROMPT_STATUS_WITHDRAWN,
    BOOKING_PROMPT_URGENCIES,
    MYCARLOS_DEVICE_STATUS_ACTIVE,
    MYCARLOS_DEVICE_STATUS_REMOVED,
    PAYMENT_REQUEST_CATEGORIES,
    PAYMENT_REQUEST_CURRENCY,
    PAYMENT_REQUEST_METHODS,
    PAYMENT_REQUEST_STATUS_PAID,
    PAYMENT_REQUEST_STATUS_READ,
    PAYMENT_REQUEST_STATUS_SENT,
    PAYMENT_REQUEST_STATUS_WITHDRAWN,
    PatientPortalAccount,
    PatientPortalBookingPrompt,
    PatientPortalMyCarlosDevice,
    PatientPortalPaymentRequest,
)
from carlos_patient_portal.unlock_secrets import create_unlock_secret

PROMPT_COUNT = 520
PAYMENT_REQUEST_COUNT = 48
EMAIL_PASSWORD_COUNT = 320
EMAIL_PASSWORD_SENDER_COUNT = 120
DEVICE_COUNT = 8
REMOVED_DEVICE_COUNT = 2
HISTORY_DAYS = 730
# Every row this seed makes carries this prefix in its operation id, invoice reference or source
# reference, which is how a second run knows the patient is already seeded.
MARKER = "fake-large-"
STAFF = "FAKE Front Desk"
STAFF_ID = "fake-provider-253"

# Long FAKE text in the scripts of the portal's languages (en, fr, es, pl, pt-BR, zh-CN, zh-TW),
# and words with no break point, which a layout must wrap or clip on purpose rather than overflow.
UNBROKEN = "FAKE-Pneumonoultramicroscopicsilicovolcanoconiosis-Hippopotomonstrosesquipedaliophobia"
LONG_NAMES = (
    "Dr. FAKE Bartholomew Maximilian Fitzgerald-Worthington-Smythe",
    "Dre FAKE Éléonore-Françoise Lefèvre-Desrosiers de Saint-Exupéry",
    "Dra. FAKE María-Guadalupe Hernández-Villaseñor y Echeverría",
    "Dr FAKE Grzegorz Brzęczyszczykiewicz-Szczebrzeszyński",
    "Dra. FAKE Conceição Gonçalves de Magalhães Albuquerque",
    "FAKE 欧阳慕容司马诸葛医生（家庭医学科，第二诊所，周一至周五）",
    "FAKE 歐陽慕容司馬諸葛醫師（家庭醫學科，第二診所，週一至週五）",
    UNBROKEN,
)
LONG_LABELS = (
    "FAKE results package for your follow-up appointment, including the cover letter and forms",
    "FAKE résumé de la consultation et ordonnance renouvelée pour les trois prochains mois",
    "FAKE resumen de la consulta con las indicaciones para la próxima cita de seguimiento",
    "FAKE podsumowanie wizyty i skierowanie do poradni specjalistycznej źrebięcia",
    "FAKE resumo da consulta e encaminhamento para o serviço de especialidade médica",
    "FAKE 化验结果、影像报告和复诊须知（请在下次就诊前阅读并携带所有相关文件）",
    "FAKE 化驗結果、影像報告和複診須知（請在下次就診前閱讀並攜帶所有相關文件）",
    UNBROKEN + UNBROKEN[:40],
)
DEVICE_NAMES = (
    "FAKE Grandmother's very old tablet in the kitchen drawer",
    "FAKE iPhone de Éléonore-Françoise (travail, ne pas jeter)",
    "FAKE 妈妈的手机（客厅充电器旁边那一台，不要拿走）",
    "FAKE 媽媽的手機（客廳充電器旁邊那一台，不要拿走）",
    "FAKE Telefon Grzegorza – służbowy, zapasowy, w szufladzie",
    UNBROKEN[:64],
    "FAKE Pixel",
    "FAKE Celular da Conceição (o antigo, com a tela trincada)",
)


@dataclass(frozen=True)
class LargeSeedResult:
    account_id: int
    already_seeded: bool
    prompts: int
    payment_requests: int
    email_passwords: int
    devices: int
    seconds: float


def _ago(now: datetime, index: int, count: int) -> datetime:
    """Spread `count` rows evenly over the last two years, index 0 the newest."""
    return now - timedelta(minutes=int(index * HISTORY_DAYS * 24 * 60 / count) + 5)


def _device_key(index: int, purpose: str) -> bytes:
    return hashlib.sha256(f"{MARKER}device-{index}-{purpose}".encode()).digest()


def _already_seeded(session: Session, account: PatientPortalAccount) -> bool:
    return bool(
        session.scalar(
            select(func.count(PatientPortalBookingPrompt.id)).where(
                PatientPortalBookingPrompt.account_id == account.id,
                PatientPortalBookingPrompt.operation_id.startswith(MARKER),
            )
        )
    )


def _prompts(account: PatientPortalAccount, now: datetime) -> list[PatientPortalBookingPrompt]:
    rows = []
    for index in range(PROMPT_COUNT):
        created_at = _ago(now, index, PROMPT_COUNT)
        # Mostly read, with every fifth unread (marked new), every seventh declined, and every
        # eleventh withdrawn (gone from the patient's list, still in the clinic's history).
        if index % 11 == 3:
            status = BOOKING_PROMPT_STATUS_WITHDRAWN
        elif index % 5 == 0:
            status = BOOKING_PROMPT_STATUS_SENT
        elif index % 7 == 2:
            status = BOOKING_PROMPT_STATUS_DECLINED_ALL
        else:
            status = BOOKING_PROMPT_STATUS_READ
        withdrawn = status == BOOKING_PROMPT_STATUS_WITHDRAWN
        rows.append(
            PatientPortalBookingPrompt(
                clinic_id=account.clinic_id,
                demographic_no=account.demographic_no,
                account_id=account.id,
                operation_id=f"{MARKER}prompt-{index:04d}",
                urgency=BOOKING_PROMPT_URGENCIES[index % len(BOOKING_PROMPT_URGENCIES)],
                appointment_type=BOOKING_PROMPT_APPOINTMENT_TYPES[
                    index % len(BOOKING_PROMPT_APPOINTMENT_TYPES)
                ],
                suggested_by=LONG_NAMES[index % len(LONG_NAMES)] if index % 4 else None,
                status=status,
                created_by=STAFF,
                created_by_id=STAFF_ID,
                created_at=created_at,
                # Still live, so the patient sees years of them at once.
                expires_at=now + timedelta(days=30 + index % 60),
                read_at=(
                    None
                    if status in (BOOKING_PROMPT_STATUS_SENT, BOOKING_PROMPT_STATUS_WITHDRAWN)
                    else created_at + timedelta(hours=6)
                ),
                withdrawn_at=created_at + timedelta(days=1) if withdrawn else None,
                withdrawn_by=STAFF if withdrawn else None,
                withdrawn_by_id=STAFF_ID if withdrawn else None,
            )
        )
    return rows


def _payment_requests(
    account: PatientPortalAccount, now: datetime
) -> list[PatientPortalPaymentRequest]:
    rows = []
    for index in range(PAYMENT_REQUEST_COUNT):
        created_at = _ago(now, index, PAYMENT_REQUEST_COUNT)
        # A quarter each: open (alternately unread and read), paid, withdrawn, and expired (an
        # unpaid request past its expiry, which the patient no longer sees).
        kind = ("open", "paid", "withdrawn", "expired")[index % 4]
        status = {
            "open": PAYMENT_REQUEST_STATUS_SENT if index % 8 == 0 else PAYMENT_REQUEST_STATUS_READ,
            "paid": PAYMENT_REQUEST_STATUS_PAID,
            "withdrawn": PAYMENT_REQUEST_STATUS_WITHDRAWN,
            "expired": PAYMENT_REQUEST_STATUS_SENT,
        }[kind]
        # From a cent to just under $100,000.00, the longest amount the portal accepts.
        amount_cents = (1, 9_999_900, 123_456, 4_500, 876_543)[index % 5] + index
        expires_at = (
            created_at + timedelta(days=1) if kind == "expired" else now + timedelta(days=45)
        )
        rows.append(
            PatientPortalPaymentRequest(
                clinic_id=account.clinic_id,
                demographic_no=account.demographic_no,
                account_id=account.id,
                operation_id=f"{MARKER}payment-{index:04d}",
                invoice_ref=f"{MARKER}invoice-{index:04d}",
                category=PAYMENT_REQUEST_CATEGORIES[index % len(PAYMENT_REQUEST_CATEGORIES)],
                payment_method=PAYMENT_REQUEST_METHODS[0],
                currency=PAYMENT_REQUEST_CURRENCY,
                amount_cents=amount_cents,
                tax_cents=amount_cents * 13 // 113 if index % 3 == 0 else 0,
                status=status,
                created_by=STAFF,
                created_by_id=STAFF_ID,
                created_at=created_at,
                due_on=(expires_at - timedelta(days=1)).date(),
                expires_at=expires_at,
                confirmed_at=created_at,
                read_at=created_at + timedelta(hours=2)
                if status != PAYMENT_REQUEST_STATUS_SENT
                else None,
                paid_at=created_at + timedelta(days=3) if kind == "paid" else None,
                withdrawn_at=created_at + timedelta(days=2) if kind == "withdrawn" else None,
                withdrawn_by=STAFF if kind == "withdrawn" else None,
                withdrawn_by_id=STAFF_ID if kind == "withdrawn" else None,
            )
        )
    return rows


def _devices(account: PatientPortalAccount, now: datetime) -> list[PatientPortalMyCarlosDevice]:
    rows = []
    for index in range(DEVICE_COUNT):
        removed = index >= DEVICE_COUNT - REMOVED_DEVICE_COUNT
        linked_at = now - timedelta(days=40 * index + 3)
        rows.append(
            PatientPortalMyCarlosDevice(
                account_id=account.id,
                device_key_id=base64.urlsafe_b64encode(_device_key(index, "id"))
                .decode()
                .rstrip("="),
                x25519_public_key=_device_key(index, "x25519"),
                ed25519_public_key=_device_key(index, "ed25519"),
                device_name=DEVICE_NAMES[index % len(DEVICE_NAMES)],
                status=MYCARLOS_DEVICE_STATUS_REMOVED if removed else MYCARLOS_DEVICE_STATUS_ACTIVE,
                linked_at=linked_at,
                # One device never seen since linking, one not seen for months, the rest recently.
                last_seen_at=None
                if index == 1
                else now - timedelta(days=90 if index == 2 else index),
                removed_at=linked_at + timedelta(days=5) if removed else None,
                removed_by=("patient", "staff")[index % 2] if removed else None,
            )
        )
    return rows


def seed_large(
    session: Session,
    account: PatientPortalAccount,
    *,
    encryption_secret: str,
    encryption_key_id: str,
    now: datetime | None = None,
) -> LargeSeedResult:
    """Give `account` the large FAKE history, inside the caller's transaction. Idempotent."""
    started = time.monotonic()
    if _already_seeded(session, account):
        return LargeSeedResult(account.id, True, 0, 0, 0, 0, time.monotonic() - started)
    now = now or datetime.now(UTC)
    prompts = _prompts(account, now)
    payment_requests = _payment_requests(account, now)
    devices = _devices(account, now)
    session.add_all([*prompts, *payment_requests, *devices])
    for index in range(EMAIL_PASSWORD_COUNT):
        created = create_unlock_secret(
            session,
            clinic_id=account.clinic_id,
            demographic_no=account.demographic_no,
            account_id=account.id,
            created_by=LONG_NAMES[index % len(LONG_NAMES)]
            + f" ({index % EMAIL_PASSWORD_SENDER_COUNT:03d})",
            created_by_id=f"{STAFF_ID}-{index % EMAIL_PASSWORD_SENDER_COUNT:03d}",
            encryption_secret=encryption_secret,
            encryption_key_id=encryption_key_id,
            label=LONG_LABELS[index % len(LONG_LABELS)][:120] + f" #{index:03d}",
            source_reference=f"{MARKER}email-{index:04d}",
        )
        # Spread over the same two years, so the date filter has something to filter.
        created.unlock_secret.created_at = _ago(now, index, EMAIL_PASSWORD_COUNT)
    session.flush()
    return LargeSeedResult(
        account.id,
        False,
        len(prompts),
        len(payment_requests),
        EMAIL_PASSWORD_COUNT,
        len(devices),
        time.monotonic() - started,
    )


def main() -> None:
    # Imported here: the settings read the environment, which a caller of seed_large() sets up
    # its own way.
    from carlos_patient_portal.config import get_settings
    from carlos_patient_portal.database import create_portal_engine, create_session_factory

    if len(sys.argv) > 2:
        raise SystemExit("usage: seed_large.py [username]")
    username = validate_username(sys.argv[1] if len(sys.argv) == 2 else "CarlosPatient")
    settings = get_settings()
    # Test data only: the settings name the database, so a shell with production (or staging)
    # settings would otherwise add hundreds of FAKE messages and open payment requests to a real
    # patient's account. Refused before any connection is made.
    if not settings.is_development:
        raise SystemExit(
            "seed_large.py adds FAKE test data and runs only with "
            f"PATIENT_PORTAL_ENVIRONMENT=development (this environment is {settings.environment})"
        )
    keyring = settings.resolved_unlock_secret_keyring
    engine = create_portal_engine(settings.database_url)
    try:
        with create_session_factory(engine)() as session, session.begin():
            account = session.scalar(
                select(PatientPortalAccount).where(
                    PatientPortalAccount.clinic_id == settings.clinic_id,
                    PatientPortalAccount.username == username,
                )
            )
            if account is None:
                raise SystemExit("no such account; run tests/seed_browser.py first")
            result = seed_large(
                session,
                account,
                encryption_secret=keyring[settings.unlock_secret_active_key_id],
                encryption_key_id=settings.unlock_secret_active_key_id,
            )
        print(
            "already seeded"
            if result.already_seeded
            else f"seeded {result.prompts} messages, {result.payment_requests} payment requests, "
            f"{result.email_passwords} email passwords and {result.devices} devices "
            f"in {result.seconds:.1f} s"
        )
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
