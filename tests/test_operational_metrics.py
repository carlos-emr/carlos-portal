"""Pin the in-process request and failure counters that the operations metrics page reports.

The HTTP tests only look for ``>= 1`` in one status group. These check the counting itself: the
status grouping and its edges, the duration total and its clamp, the separation of requests from
failures, that a snapshot is a copy, and that every operation takes the collector's lock.
"""

import threading

import pytest

from carlos_patient_portal.runtime import PortalOperationalMetrics

# How long a call that must be waiting on a held lock is given to (wrongly) finish.
LOCK_WAIT_SECONDS = 0.3


def test_a_new_collector_reports_nothing() -> None:
    assert PortalOperationalMetrics().snapshot() == {
        "requests": {},
        "failures": {},
        "request_duration_ms_total": 0,
    }


def test_requests_are_counted_by_the_hundreds_of_their_status_code() -> None:
    metrics = PortalOperationalMetrics()

    for status_code in (100, 200, 204, 299, 301, 404, 429, 500, 503):
        metrics.record_request(status_code, 1)

    assert metrics.snapshot()["requests"] == {
        "1xx": 1,
        "2xx": 3,
        "3xx": 1,
        "4xx": 2,
        "5xx": 2,
    }


@pytest.mark.parametrize(
    ("status_code", "group"),
    [
        (100, "1xx"),
        (199, "1xx"),
        (200, "2xx"),
        (299, "2xx"),
        (300, "3xx"),
        (399, "3xx"),
        (400, "4xx"),
        (499, "4xx"),
        (500, "5xx"),
        (599, "5xx"),
    ],
)
def test_each_status_code_lands_in_the_group_of_its_hundred(status_code: int, group: str) -> None:
    metrics = PortalOperationalMetrics()

    metrics.record_request(status_code, 1)

    assert metrics.snapshot()["requests"] == {group: 1}


@pytest.mark.parametrize(
    ("status_code", "group"),
    [(0, "0xx"), (99, "0xx"), (600, "6xx"), (999, "9xx"), (1000, "10xx"), (-1, "-1xx")],
)
def test_a_status_code_outside_100_to_599_is_still_counted_under_its_own_hundred(
    status_code: int, group: str
) -> None:
    """The class does not validate: an out-of-range code gets a group of its own and is not lost."""
    metrics = PortalOperationalMetrics()

    metrics.record_request(status_code, 1)

    assert metrics.snapshot()["requests"] == {group: 1}


def test_durations_are_summed_across_every_request_and_status() -> None:
    metrics = PortalOperationalMetrics()

    metrics.record_request(200, 120)
    metrics.record_request(404, 30)
    metrics.record_request(503, 7)

    assert metrics.snapshot()["request_duration_ms_total"] == 157


def test_a_negative_duration_on_a_new_collector_leaves_the_total_exactly_zero() -> None:
    metrics = PortalOperationalMetrics()

    metrics.record_request(200, -40)
    metrics.record_request(200, -1_000_000_000)

    snapshot = metrics.snapshot()
    assert snapshot["request_duration_ms_total"] == 0
    assert snapshot["requests"] == {"2xx": 2}


def test_a_negative_duration_adds_nothing_but_the_request_is_still_counted() -> None:
    metrics = PortalOperationalMetrics()
    metrics.record_request(200, 150)

    metrics.record_request(200, -40)
    metrics.record_request(200, 0)

    snapshot = metrics.snapshot()
    assert snapshot["request_duration_ms_total"] == 150
    assert snapshot["requests"] == {"2xx": 3}


def test_failures_are_counted_per_type_and_leave_the_request_figures_alone() -> None:
    metrics = PortalOperationalMetrics()
    metrics.record_request(200, 10)

    metrics.record_failure("database")
    metrics.record_failure("database")
    metrics.record_failure("mfa_delivery")

    snapshot = metrics.snapshot()
    assert snapshot["failures"] == {"database": 2, "mfa_delivery": 1}
    assert snapshot["requests"] == {"2xx": 1}
    assert snapshot["request_duration_ms_total"] == 10


def test_a_failure_type_that_looks_like_a_status_group_is_not_a_request() -> None:
    metrics = PortalOperationalMetrics()

    metrics.record_failure("5xx")

    snapshot = metrics.snapshot()
    assert snapshot["failures"] == {"5xx": 1}
    assert snapshot["requests"] == {}


def test_changing_a_snapshot_does_not_change_the_collector() -> None:
    metrics = PortalOperationalMetrics()
    metrics.record_request(200, 5)
    metrics.record_failure("database")

    snapshot = metrics.snapshot()
    snapshot["requests"]["2xx"] = 99  # type: ignore[index]
    snapshot["failures"]["database"] = 99  # type: ignore[index]
    snapshot["failures"]["invented"] = 1  # type: ignore[index]

    assert metrics.snapshot() == {
        "requests": {"2xx": 1},
        "failures": {"database": 1},
        "request_duration_ms_total": 5,
    }


def test_an_earlier_snapshot_does_not_follow_later_records() -> None:
    metrics = PortalOperationalMetrics()
    metrics.record_request(200, 5)
    earlier = metrics.snapshot()

    metrics.record_request(500, 7)
    metrics.record_failure("database")

    assert earlier == {
        "requests": {"2xx": 1},
        "failures": {},
        "request_duration_ms_total": 5,
    }
    assert metrics.snapshot()["requests"] == {"2xx": 1, "5xx": 1}


def test_two_collectors_do_not_share_their_counts() -> None:
    first = PortalOperationalMetrics()
    second = PortalOperationalMetrics()

    first.record_request(200, 9)
    first.record_failure("database")

    assert second.snapshot() == {
        "requests": {},
        "failures": {},
        "request_duration_ms_total": 0,
    }


def _blocks_while_lock_is_held(metrics: PortalOperationalMetrics, operation) -> bool:
    """True if ``operation`` cannot finish while the collector's lock is held elsewhere.

    Holding the lock here and watching the worker is deterministic: an operation that skipped the
    lock would never ask for it and fails the assert below. (A racing-threads test alone could pass
    by luck, because the interpreter rarely switches threads inside these short updates.)

    The collector's lock is swapped for one that reports when the operation asks for it, and the
    wait below starts only after that. Waiting on a "worker started" signal instead would let a
    lockless operation pass whenever its thread was descheduled before running it.
    """
    real_lock = metrics._lock
    requested = threading.Event()
    finished = threading.Event()

    class ReportingLock:
        def __enter__(self) -> None:
            requested.set()
            real_lock.acquire()

        def __exit__(self, *exc_info: object) -> None:
            real_lock.release()

    metrics._lock = ReportingLock()

    def run() -> None:
        operation()
        finished.set()

    # This thread holds the real lock directly, so only the operation sets `requested`.
    with real_lock:
        worker = threading.Thread(target=run, daemon=True)
        worker.start()
        assert requested.wait(5), "the operation never asked for the collector's lock"
        finished_while_held = finished.wait(LOCK_WAIT_SECONDS)
    worker.join(timeout=5)
    assert finished.is_set(), "the operation never finished after the lock was released"
    return not finished_while_held


def test_recording_a_request_waits_for_the_collectors_lock() -> None:
    metrics = PortalOperationalMetrics()

    assert _blocks_while_lock_is_held(metrics, lambda: metrics.record_request(200, 5))
    assert metrics.snapshot()["requests"] == {"2xx": 1}


def test_recording_a_failure_waits_for_the_collectors_lock() -> None:
    metrics = PortalOperationalMetrics()

    assert _blocks_while_lock_is_held(metrics, lambda: metrics.record_failure("database"))
    assert metrics.snapshot()["failures"] == {"database": 1}


def test_taking_a_snapshot_waits_for_the_collectors_lock() -> None:
    metrics = PortalOperationalMetrics()

    assert _blocks_while_lock_is_held(metrics, metrics.snapshot)


def test_threads_recording_together_lose_no_count() -> None:
    metrics = PortalOperationalMetrics()
    per_thread = 2_000

    def record() -> None:
        for _ in range(per_thread):
            metrics.record_request(200, 2)
            metrics.record_failure("database")

    threads = [threading.Thread(target=record) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)

    assert metrics.snapshot() == {
        "requests": {"2xx": 4 * per_thread},
        "failures": {"database": 4 * per_thread},
        "request_duration_ms_total": 4 * per_thread * 2,
    }
