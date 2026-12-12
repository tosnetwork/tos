"""Conservative clock bounds for independently authenticated N6 timing probes.

Controller and host clock IDs identify a boot and monotonic time domain. A
caller must bind those IDs and the probes to the actual run and approve the
maximum relative rate error before using these bounds as release evidence.
"""

from dataclasses import dataclass
from pathlib import Path


def linux_monotonic_identity() -> dict[str, str | int]:
    clock = Path("/proc/self/ns/time").stat()
    return {
        "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        "time_namespace_device": clock.st_dev,
        "time_namespace_inode": clock.st_ino,
    }


@dataclass(frozen=True)
class ClockProbe:
    controller_clock_id: str
    host_clock_id: str
    controller_sent_ns: int
    host_received_ns: int
    host_sent_ns: int
    controller_received_ns: int


@dataclass(frozen=True)
class ClockInterval:
    controller_clock_id: str
    earliest_ns: int
    latest_ns: int


def _validate_probes(
    event_ns: int,
    host_clock_id: str,
    before: ClockProbe,
    after: ClockProbe,
    max_rate_error_ppm: int,
) -> None:
    if (
        not host_clock_id
        or before.host_clock_id != host_clock_id
        or after.host_clock_id != host_clock_id
        or not before.controller_clock_id
        or before.controller_clock_id != after.controller_clock_id
    ):
        raise ValueError("calibration clock identity differs")
    if type(event_ns) is not int or event_ns < 0:
        raise ValueError("invalid calibration event timestamp")
    if type(max_rate_error_ppm) is not int or not 0 <= max_rate_error_ppm < 1_000_000:
        raise ValueError("invalid relative clock rate bound")
    for probe in (before, after):
        stamps = (
            probe.controller_sent_ns,
            probe.host_received_ns,
            probe.host_sent_ns,
            probe.controller_received_ns,
        )
        if (
            any(type(stamp) is not int or stamp < 0 for stamp in stamps)
            or probe.controller_sent_ns > probe.controller_received_ns
            or probe.host_received_ns > probe.host_sent_ns
        ):
            raise ValueError("invalid calibration probe timestamp order")


def bound_controller_time(
    event_ns: int,
    host_clock_id: str,
    before: ClockProbe,
    after: ClockProbe,
    *,
    max_rate_error_ppm: int,
) -> ClockInterval:
    """Map a host event bracketed by two probes to the controller's monotonic clock."""
    _validate_probes(event_ns, host_clock_id, before, after, max_rate_error_ppm)
    if not (
        before.controller_received_ns < after.controller_sent_ns
        and before.host_sent_ns <= event_ns <= after.host_received_ns
    ):
        raise ValueError("calibration probes do not bracket the event")

    def drift(stamp_ns: int) -> int:
        return (abs(event_ns - stamp_ns) * max_rate_error_ppm + 999_999) // 1_000_000

    earliest = max(
        before.controller_sent_ns,
        *(
            probe.controller_sent_ns
            + event_ns
            - probe.host_received_ns
            - drift(probe.host_received_ns)
            for probe in (before, after)
        ),
    )
    latest = min(
        after.controller_received_ns,
        *(
            probe.controller_received_ns + event_ns - probe.host_sent_ns + drift(probe.host_sent_ns)
            for probe in (before, after)
        ),
    )
    if earliest > latest:
        raise ValueError("calibration probes give inconsistent clock bounds")
    return ClockInterval(before.controller_clock_id, earliest, latest)


def bound_host_time(
    event_ns: int, before: ClockProbe, after: ClockProbe, *, max_rate_error_ppm: int
) -> tuple[int, int]:
    """Bound the host's time at a bracketed controller event."""
    _validate_probes(event_ns, before.host_clock_id, before, after, max_rate_error_ppm)
    if not (
        before.controller_received_ns <= event_ns <= after.controller_sent_ns
        and before.host_sent_ns < after.host_received_ns
    ):
        raise ValueError("calibration probes do not bracket the controller event")

    # Divide by the smallest possible controller/host rate when inverting
    # the approved relative rate bound. Delays need not be symmetric.
    denominator = 1_000_000 - max_rate_error_ppm

    def drift(stamp_ns: int) -> int:
        return (abs(event_ns - stamp_ns) * max_rate_error_ppm + denominator - 1) // denominator

    earliest = max(
        before.host_sent_ns,
        *(
            probe.host_sent_ns
            + event_ns
            - probe.controller_received_ns
            - drift(probe.controller_received_ns)
            for probe in (before, after)
        ),
    )
    latest = min(
        after.host_received_ns,
        *(
            probe.host_received_ns
            + event_ns
            - probe.controller_sent_ns
            + drift(probe.controller_sent_ns)
            for probe in (before, after)
        ),
    )
    if earliest > latest:
        raise ValueError("calibration probes give inconsistent host clock bounds")
    return earliest, latest


def bound_elapsed(start: ClockInterval, finish: ClockInterval) -> tuple[int, int]:
    """Return inclusive causal elapsed-time bounds in nanoseconds."""
    if not start.controller_clock_id or start.controller_clock_id != finish.controller_clock_id:
        raise ValueError("elapsed-time controller clock identity differs")
    if start.earliest_ns > start.latest_ns or finish.earliest_ns > finish.latest_ns:
        raise ValueError("invalid clock interval")
    upper = finish.latest_ns - start.earliest_ns
    if upper < 0:
        raise ValueError("clock bounds exclude a causal event order")
    return max(0, finish.earliest_ns - start.latest_ns), upper
