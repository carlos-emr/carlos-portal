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

"""The CARLOS jobs the portal knows: callers that run with no person behind them.

A job signs its own `X-CARLOS-Job-Assertion` with its own key and is never a CARLOS provider. The
list is code, not configuration: adding a job, or giving one another permission, is a reviewed
change here. Configuration only supplies each job's public keys
(`PATIENT_PORTAL_INTERNAL_JOB_ASSERTION_PUBLIC_KEYRING`), and a job without keys is off.

This module imports nothing from the rest of the package, so the settings, the verifier and the
routes can all read the same list without an import cycle.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

JOB_NAME_PATTERN = re.compile(r"[a-z0-9-]{1,32}")

JOB_BOOKING_SYNC = "booking-sync"
JOB_PAYMENT_SETTLEMENT = "payment-settlement"
JOB_SIGNUP_POLL = "signup-poll"
JOB_KEY_PUBLISH = "key-publish"
JOB_DELIVERY_SYNC = "delivery-sync"
JOB_DEVICE_APPROVAL_SYNC = "device-approval-sync"

# Spelled out rather than imported from internal_routes, which imports this module.
PERMISSION_BOOKING_PROMPT_SYNC = "portal.booking_prompt.sync"
PERMISSION_REPORT_PAID = "portal.payment.report_paid"
# The hourly job's late confirm that CARLOS saved a payment request, so the patient may see it.
PERMISSION_CONFIRM_SAVED = "portal.payment.confirm"
# When a payment saved in CARLOS changes an invoice's balance, CARLOS itself (not the clerk who
# saved it, who may hold no portal right) withdraws the request for the old amount and asks for
# the new one.
PERMISSION_WITHDRAW_OPERATION = "portal.payment.withdraw"
PERMISSION_REQUEST_PAYMENT = "portal.payment.request"
PERMISSION_SIGNUP_MANAGE = "portal.signup.manage"
PERMISSION_INVITE_MANAGE = "portal.invite.manage"
PERMISSION_CLINIC_KEYS_PUBLISH = "portal.mycarlos.clinic_keys.publish"
PERMISSION_DELIVERY_UPLOAD = "portal.mycarlos.delivery.upload"
PERMISSION_DELIVERY_EVENTS_READ = "portal.mycarlos.delivery.events.read"
PERMISSION_DELIVERY_EVENTS_ACK = "portal.mycarlos.delivery.events.ack"
# Hold design, stage 3: CARLOS reads each device's longest copy before it seals one.
PERMISSION_DELIVERY_HOLDS_READ = "portal.mycarlos.delivery.holds.read"
# Sending to the clinic (mycarlos-send/1): the key-publish job stores the clinic's signed inbox
# key statement, which the send capabilities relay. Re-signed with each key publish.
PERMISSION_INBOX_KEY_PUBLISH = "portal.mycarlos.send.inbox_key.publish"
# CARLOS's upload-sync job claims completed sends, reads their sealed parts under its lease and
# answers with the clinic's signed acknowledgement. Its own job and key: a leaked key here reads
# sealed uploads, nothing else. Named for the request feature, like `portal.payment.*`.
JOB_UPLOAD_SYNC = "upload-sync"
PERMISSION_UPLOAD_REQUEST_COLLECT = "portal.upload_request.collect"

PERMISSION_APPROVAL_REQUESTS_READ = "portal.mycarlos.device_approval.requests.read"
PERMISSION_APPROVAL_CHALLENGES_PUBLISH = "portal.mycarlos.device_approval.challenges.publish"
PERMISSION_APPROVAL_PROOFS_READ = "portal.mycarlos.device_approval.approvals.read"
PERMISSION_APPROVAL_DECISIONS_PUBLISH = "portal.mycarlos.device_approval.decisions.publish"
PERMISSION_APPROVAL_DEVICES_REMOVE = "portal.mycarlos.device_approval.devices.remove"
# Clinic code v1 (mycarlos#141): CARLOS reads and consumes the codes devices submit.
PERMISSION_APPROVAL_CODES_READ = "portal.mycarlos.device_approval.codes.read"
PERMISSION_APPROVAL_CODES_CONSUME = "portal.mycarlos.device_approval.codes.consume"
APPROVAL_PERMISSIONS = frozenset(
    {
        PERMISSION_APPROVAL_REQUESTS_READ,
        PERMISSION_APPROVAL_CHALLENGES_PUBLISH,
        PERMISSION_APPROVAL_PROOFS_READ,
        PERMISSION_APPROVAL_DECISIONS_PUBLISH,
        PERMISSION_APPROVAL_DEVICES_REMOVE,
        PERMISSION_APPROVAL_CODES_READ,
        PERMISSION_APPROVAL_CODES_CONSUME,
    }
)


@dataclass(frozen=True)
class SystemJob:
    name: str
    display_name: str
    permissions: frozenset[str]

    @property
    def actor_id(self) -> str:
        """The audit actor id: prefixed so it can never be mistaken for a CARLOS provider number."""
        return f"job:{self.name}"


SYSTEM_JOBS: Mapping[str, SystemJob] = MappingProxyType(
    {
        JOB_PAYMENT_SETTLEMENT: SystemJob(
            name=JOB_PAYMENT_SETTLEMENT,
            display_name="Clinic payment settlement",
            permissions=frozenset(
                {
                    PERMISSION_REPORT_PAID,
                    PERMISSION_CONFIRM_SAVED,
                    PERMISSION_WITHDRAW_OPERATION,
                    PERMISSION_REQUEST_PAYMENT,
                }
            ),
        ),
        JOB_BOOKING_SYNC: SystemJob(
            name=JOB_BOOKING_SYNC,
            display_name="Clinic booking",
            permissions=frozenset({PERMISSION_BOOKING_PROMPT_SYNC}),
        ),
        # CARLOS's self sign-up poller. The two sign-up routes (carlos-portal#16) accept it claiming
        # `portal.signup.manage`, which only a job may hold. The existing invite routes still take
        # staff only; the job's own invite route is a follow-up that ties each invite to a request
        # the job has claimed.
        JOB_SIGNUP_POLL: SystemJob(
            name=JOB_SIGNUP_POLL,
            display_name="Patient self sign-up",
            permissions=frozenset({PERMISSION_SIGNUP_MANAGE, PERMISSION_INVITE_MANAGE}),
        ),
        # Publishes CARLOS's clinic signing public keys for Send to myCarlos (carlos-portal#41).
        # Only while PATIENT_PORTAL_MYCARLOS_DELIVERY_ENABLED is on does a route accept it.
        JOB_KEY_PUBLISH: SystemJob(
            name=JOB_KEY_PUBLISH,
            display_name="Clinic signing keys",
            permissions=frozenset({PERMISSION_CLINIC_KEYS_PUBLISH, PERMISSION_INBOX_KEY_PUBLISH}),
        ),
        # Collects patients' sends for the clinic (mycarlos-send/1). Only while
        # PATIENT_PORTAL_MYCARLOS_SEND_ENABLED is on does a route accept it.
        JOB_UPLOAD_SYNC: SystemJob(
            name=JOB_UPLOAD_SYNC,
            display_name="Patient uploads",
            permissions=frozenset({PERMISSION_UPLOAD_REQUEST_COLLECT}),
        ),
        JOB_DEVICE_APPROVAL_SYNC: SystemJob(
            name=JOB_DEVICE_APPROVAL_SYNC,
            display_name="Clinic device approval",
            permissions=APPROVAL_PERMISSIONS,
        ),
        JOB_DELIVERY_SYNC: SystemJob(
            name=JOB_DELIVERY_SYNC,
            display_name="Clinic document delivery",
            permissions=frozenset(
                {
                    PERMISSION_DELIVERY_UPLOAD,
                    PERMISSION_DELIVERY_EVENTS_READ,
                    PERMISSION_DELIVERY_EVENTS_ACK,
                    PERMISSION_DELIVERY_HOLDS_READ,
                }
            ),
        ),
    }
)

# Permissions only a job may hold. A staff assertion carrying one is refused on every route, so a
# job's right can never ride on a person's login.
JOB_ONLY_PERMISSIONS = APPROVAL_PERMISSIONS | frozenset(
    {
        PERMISSION_BOOKING_PROMPT_SYNC,
        PERMISSION_REPORT_PAID,
        PERMISSION_CONFIRM_SAVED,
        PERMISSION_WITHDRAW_OPERATION,
        PERMISSION_REQUEST_PAYMENT,
        PERMISSION_SIGNUP_MANAGE,
        PERMISSION_CLINIC_KEYS_PUBLISH,
        PERMISSION_INBOX_KEY_PUBLISH,
        PERMISSION_UPLOAD_REQUEST_COLLECT,
        PERMISSION_DELIVERY_UPLOAD,
        PERMISSION_DELIVERY_EVENTS_READ,
        PERMISSION_DELIVERY_EVENTS_ACK,
        PERMISSION_DELIVERY_HOLDS_READ,
    }
)
