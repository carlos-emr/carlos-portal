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

"""A per-client budget for the audit rows written when a bearer token is refused (#209).

Every refused bearer request used to commit one row to the audit table, which keeps its rows for
25 years, so one client could write rows as fast as the request limiter let it. The budget keeps
the first few refusals of each client in each window as ordinary rows, so an investigator still
sees who tried and when, and replaces the rest with one summary row per client per window that
carries the count. The count of a window is therefore never lost, only folded.

The state is per process, like the request limiter, and bounded: the oldest clients are dropped
once ``max_clients`` are tracked, and a dropped or expired window's count is returned as a summary
first. A restart loses at most one window of pending counts, which is why the first suppression of
each window is also logged by the caller.
"""

from collections import OrderedDict
from dataclasses import dataclass, field
from threading import Lock
from time import monotonic

# The reason of the one row that stands for the refusals of a window that were not written; its
# resource_id is "suppressed=<count>".
AUDIT_REASON_AUTHENTICATION_FAILED_SUPPRESSED = "authentication_failed_suppressed"

# At most this many expired windows are folded into summaries by one call, so a burst of expiries
# cannot make one request pay for all of them; the rest are folded by the calls that follow.
MAX_SUMMARIES_PER_CALL = 20


@dataclass
class _ClientWindow:
    started_at: float
    written: int = 0
    suppressed: int = 0


@dataclass(frozen=True)
class SuppressedSummary:
    """A finished window in which ``count`` refusals of ``client`` were not written as rows."""

    client: str
    count: int


@dataclass(frozen=True)
class AuditDecision:
    """What to write for one refusal.

    ``write_row`` says whether this refusal is written as an ordinary row. ``first_suppressed`` is
    true once per client per window, for the refusal that begins the suppression, so the caller can
    log it. ``summaries`` are windows that ended and are due their one summary row each.
    """

    write_row: bool
    first_suppressed: bool = False
    summaries: tuple[SuppressedSummary, ...] = field(default_factory=tuple)


class AuditFailureBudget:
    def __init__(
        self,
        *,
        window_seconds: int = 300,
        free_rows_per_client: int = 5,
        max_clients: int = 10_000,
    ) -> None:
        self.window_seconds = window_seconds
        self.free_rows_per_client = free_rows_per_client
        self.max_clients = max_clients
        # Ordered by the start of each client's window: a window is only ever restarted by
        # removing the client and adding it again at the end.
        self._clients: OrderedDict[str, _ClientWindow] = OrderedDict()
        self._lock = Lock()

    def admit(self, client: str, *, now: float | None = None) -> AuditDecision:
        """Charge one refusal of ``client`` and say what to write for it."""
        current_time = now if now is not None else monotonic()
        summaries: list[SuppressedSummary] = []
        with self._lock:
            self._fold_expired(current_time, summaries)
            window = self._clients.get(client)
            if window is not None and current_time - window.started_at >= self.window_seconds:
                # Its window ended but the cap above left it unfolded: end it here, so that a
                # window is never longer than window_seconds however many others expired.
                del self._clients[client]
                if window.suppressed:
                    summaries.append(SuppressedSummary(client, window.suppressed))
                window = None
            if window is None:
                if len(self._clients) >= self.max_clients:
                    evicted_client, evicted = self._clients.popitem(last=False)
                    if evicted.suppressed:
                        summaries.append(SuppressedSummary(evicted_client, evicted.suppressed))
                window = self._clients[client] = _ClientWindow(started_at=current_time)
            if window.written < self.free_rows_per_client:
                window.written += 1
                return AuditDecision(write_row=True, summaries=tuple(summaries))
            window.suppressed += 1
            return AuditDecision(
                write_row=False,
                first_suppressed=window.suppressed == 1,
                summaries=tuple(summaries),
            )

    def _fold_expired(self, current_time: float, summaries: list[SuppressedSummary]) -> None:
        folded = 0
        while self._clients and folded < MAX_SUMMARIES_PER_CALL:
            client, window = next(iter(self._clients.items()))
            if current_time - window.started_at < self.window_seconds:
                return
            del self._clients[client]
            if window.suppressed:
                summaries.append(SuppressedSummary(client, window.suppressed))
                folded += 1
