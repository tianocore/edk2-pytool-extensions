"""fpdt_trace.py.

Copyright (c) Microsoft Corporation
SPDX-License-Identifier: BSD-2-Clause-Patent

Builds a timeline of the firmware boot from Firmware Basic Boot Performance Table (FBPT) records and writes it in the
Chrome trace event format, which the Performance tab of the Chrome and Edge developer tools and chrome://tracing open.

The FBPT is a trace: each measurement is a start record and an end record. This module pairs the records into
intervals and nests every interval under the interval that contains it. `fpdt_parser -c` uses it.

Functions:
    build_trace(records: Iterable[ET.Element], guids: dict, model: str, uefi_version: str) -> BootTrace:
        Pair FBPT records, given as the XML elements that fpdt_parser builds, into nested interval trees.
    build_tree(intervals: list[Interval], messages: list[str]) -> list[Interval]:
        Nest each interval under the innermost interval that contains it.
    write_chrome_trace(trace: BootTrace, out: TextIO) -> None:
        Write the trees, events and milestones in the Chrome trace event format.
"""

import json
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Iterable, Optional, TextIO

# Labels for the start progress IDs defined in MdePkg/Include/Library/PerformanceLib.h.
# The matching end ID is the start ID + 1.
PROGRESS_ID_KIND = {
    0x01: "Entrypoint",
    0x03: "LoadImage",
    0x05: "BindingStart",
    0x07: "BindingSupport",
    0x09: "BindingStop",
    0x10: "EventSignal",
    0x20: "Callback",
    0x30: "Function",
    0x40: "Inmodule",
    0x50: "Crossmodule",
}
EVENT_PROGRESS_ID = 0x00

# Phase spans (PEI, DXE, BDS) start in one module and end in another. They overlap the module work, so they get a
# track of their own instead of joining the call nesting.
PHASE_KIND = "Crossmodule"
LANE_MAIN = "Main"
LANE_PHASES = "Phases"

BASIC_BOOT_FIELDS = (
    ("ResetEnd", "Reset end"),
    ("OSLoaderLoadImageStart", "OS loader LoadImage"),
    ("OSLoaderStartImageStart", "OS loader StartImage"),
    ("ExitBootServicesEntry", "ExitBootServices entry"),
    ("ExitBootServicesExit", "ExitBootServices exit"),
)

# Track (thread) IDs for the Chrome trace event format, in display order.
CHROME_TRACKS = ((1, LANE_PHASES), (2, LANE_MAIN), (3, "Events"), (4, "Milestones"))


@dataclass
class Interval:
    """A paired start and end record, and the intervals nested inside it.

    Attributes:
        name (str): Display name, for example "Entry: BdsDxe".
        kind (str): Measurement type, for example "Entrypoint" or "BindingStart".
        start (float): Start time in milliseconds.
        end (float): End time in milliseconds.
        guid (str): GUID of the module (or of the caller for event records).
        lane (str): LANE_MAIN or LANE_PHASES.
        open (bool): True if no end record was found and the interval was closed at the end of the trace.
        clipped (bool): True if the interval ended after its parent and was cut at the parent's end.
        children (list[Interval]): Intervals nested inside this one, in start order.
    """

    name: str
    kind: str
    start: float
    end: float
    guid: str = ""
    lane: str = LANE_MAIN
    open: bool = False
    clipped: bool = False
    children: list["Interval"] = field(default_factory=list)

    @property
    def duration(self) -> float:
        """Length of the interval in milliseconds."""
        return self.end - self.start

    @property
    def self_time(self) -> float:
        """Time in the interval that no child covers, in milliseconds."""
        return max(0.0, self.duration - sum(child.duration for child in self.children))


@dataclass
class Instant:
    """A single point in time (PERF_EVENT, or a basic boot record milestone)."""

    name: str
    time: float
    guid: str = ""


@dataclass
class BootTrace:
    """Everything built from one FBPT.

    Attributes:
        main (list[Interval]): Roots of the module and code span tree.
        phases (list[Interval]): Roots of the phase tree (PEI, DXE, BDS).
        instants (list[Instant]): PERF_EVENT points.
        milestones (list[Instant]): Non-zero fields of the basic boot performance record.
        messages (list[str]): Records that could not be paired or had to be adjusted.
        model (str): Model name of the system.
        uefi_version (str): UEFI version of the system.
    """

    main: list[Interval] = field(default_factory=list)
    phases: list[Interval] = field(default_factory=list)
    instants: list[Instant] = field(default_factory=list)
    milestones: list[Instant] = field(default_factory=list)
    messages: list[str] = field(default_factory=list)
    model: str = ""
    uefi_version: str = ""


def _start_id(progress_id: int) -> tuple[int, bool]:
    """Return the start progress ID that the given ID belongs to, and whether the given ID is a start.

    Core IDs 0x01-0x0F use odd = start and even = end. Other IDs, including custom IDs from PERF_START_EX, use a low
    nibble of 0 for the start and a non-zero low nibble for the end.
    """
    if progress_id < 0x10:
        return (progress_id, True) if progress_id % 2 == 1 else (progress_id - 1, False)
    return progress_id & 0xFFF0, (progress_id & 0x000F) == 0


def _value(record: ET.Element, tag: str) -> str:
    element = record.find(tag)
    return element.attrib.get("Value", "") if element is not None else ""


def _name(guids: dict[str, str], guid: str) -> str:
    return guids.get(guid.upper(), guid) if guid else ""


def _pair_key(kind: str, record: ET.Element) -> tuple:
    """Return the fields that a start record and its end record share for this kind of measurement."""
    guid = _value(record, "GUID") or _value(record, "GUID1")
    if kind == "LoadImage":
        # The start record is written before the image has a handle, so its GUID is often zero. The QWORD is a
        # load counter that both records carry.
        return (kind, _value(record, "Qword"))
    if kind.startswith("Binding"):
        # One driver's Start() runs once per controller; the QWORD is the controller handle.
        return (kind, guid, _value(record, "Qword"))
    if kind == PHASE_KIND:
        # A phase starts in one module and ends in another, so only the string matches.
        return (kind, _value(record, "String"))
    if kind in ("EventSignal", "Callback"):
        return (kind, guid, _value(record, "GUID2"), _value(record, "String"))
    if kind == "Entrypoint":
        return (kind, guid)
    return (kind, guid, _value(record, "String"))


def _display_name(kind: str, start: ET.Element, end: ET.Element, guids: dict[str, str]) -> str:
    """Build the frame label from the start and end records of a pair."""
    guid = _value(end, "GUID") or _value(end, "GUID1") or _value(start, "GUID") or _value(start, "GUID1")
    module = _name(guids, guid)
    string = _value(start, "String") or _value(end, "String")
    if kind == "Entrypoint":
        return f"Entry: {module}"
    if kind == "LoadImage":
        return f"Load: {module}"
    if kind.startswith("Binding"):
        action = kind[len("Binding") :]
        device = _value(end, "String") or f"handle {_value(start, 'Qword')}"
        return f"{action}: {module} on {device}"
    if kind == "EventSignal":
        return f"Signal: {_name(guids, _value(start, 'GUID2'))} ({string})"
    if kind == "Callback":
        return f"Callback: {string} ({_name(guids, _value(start, 'GUID2'))})"
    if kind == PHASE_KIND:
        return string
    return f"{module}: {string}" if string else module


def _timestamp(record: ET.Element) -> float:
    return float(record.find("Timestamp").attrib["ValueInMilliseconds"])


def _pair_records(records: Iterable[ET.Element], guids: dict[str, str], trace: BootTrace) -> list[Interval]:
    """Pair start and end records into intervals, and collect instants and milestones."""
    intervals: list[Interval] = []
    open_starts: dict[tuple, list[ET.Element]] = {}
    last_time = 0.0

    for record in records:
        if record.tag == "FirmwareBasicBootPerformanceEvent":
            for tag, label in BASIC_BOOT_FIELDS:
                element = record.find(tag)
                if element is not None and float(element.attrib["ValueInMilliseconds"]) > 0:
                    trace.milestones.append(Instant(label, float(element.attrib["ValueInMilliseconds"])))
            continue

        if record.find("ProgressID") is None or record.find("Timestamp") is None:
            continue

        progress_id = int(_value(record, "ProgressID"), 16)
        time = _timestamp(record)
        last_time = max(last_time, time)

        if progress_id == EVENT_PROGRESS_ID:
            guid = _value(record, "GUID")
            string = _value(record, "String")
            module = _name(guids, guid)
            trace.instants.append(Instant(f"{module}: {string}" if module and string else string or module, time, guid))
            continue

        start_id, is_start = _start_id(progress_id)
        kind = PROGRESS_ID_KIND.get(start_id, f"0x{start_id:04X}")
        key = _pair_key(kind, record)

        if is_start:
            open_starts.setdefault(key, []).append(record)
            continue

        starts = open_starts.get(key)
        if not starts:
            trace.messages.append(f"End record without a start: {kind} {key[1:]} at {time:.3f} ms")
            continue

        start = starts.pop()
        intervals.append(
            Interval(
                name=_display_name(kind, start, record, guids),
                kind=kind,
                start=_timestamp(start),
                end=time,
                guid=_value(record, "GUID") or _value(record, "GUID1"),
                lane=LANE_PHASES if kind == PHASE_KIND else LANE_MAIN,
            )
        )

    # Starts that never ended: code that does not return (BDS) or that was still running when the table was read.
    for key, starts in open_starts.items():
        for start in starts:
            kind = key[0]
            intervals.append(
                Interval(
                    name=_display_name(kind, start, start, guids) + " (open)",
                    kind=kind,
                    start=_timestamp(start),
                    end=last_time,
                    guid=_value(start, "GUID") or _value(start, "GUID1"),
                    lane=LANE_PHASES if kind == PHASE_KIND else LANE_MAIN,
                    open=True,
                )
            )
            trace.messages.append(f"Start record without an end: {kind} {key[1:]}, closed at {last_time:.3f} ms")

    return intervals


def build_tree(intervals: list[Interval], messages: list[str]) -> list[Interval]:
    """Nest each interval under the innermost interval that contains it.

    An interval that starts inside another one but ends after it is cut at the parent's end and marked clipped, so
    that the result is a proper tree.

    Args:
        intervals (list[Interval]): Intervals of one lane.
        messages (list[str]): List that receives a message for each clipped interval.

    Returns:
        list[Interval]: The root intervals, in start order.
    """
    roots: list[Interval] = []
    stack: list[Interval] = []
    for interval in sorted(intervals, key=lambda i: (i.start, -i.end)):
        while stack and stack[-1].end <= interval.start:
            stack.pop()
        if stack:
            parent = stack[-1]
            if interval.end > parent.end:
                messages.append(
                    f"Clipped '{interval.name}' ({interval.start:.3f}-{interval.end:.3f} ms) "
                    f"to the end of '{parent.name}' ({parent.end:.3f} ms)"
                )
                interval.end = parent.end
                interval.clipped = True
            parent.children.append(interval)
        else:
            roots.append(interval)
        stack.append(interval)
    return roots


def build_trace(
    records: Iterable[ET.Element],
    guids: Optional[dict[str, str]] = None,
    model: str = "",
    uefi_version: str = "",
) -> BootTrace:
    """Pair FBPT records into nested interval trees.

    Args:
        records (Iterable[ET.Element]): FBPT records in table order, as the XML elements that the fpdt_parser record
            classes return from to_xml().
        guids (dict[str, str]): Optional map of upper-case GUID strings to names.
        model (str): Model name of the system.
        uefi_version (str): UEFI version of the system.

    Returns:
        BootTrace: The phase and main trees, instants, milestones and messages.
    """
    guids = guids or {}
    trace = BootTrace(model=model, uefi_version=uefi_version)
    intervals = _pair_records(records, guids, trace)
    trace.main = build_tree([i for i in intervals if i.lane == LANE_MAIN], trace.messages)
    trace.phases = build_tree([i for i in intervals if i.lane == LANE_PHASES], trace.messages)
    trace.instants.sort(key=lambda i: i.time)
    return trace


def write_chrome_trace(trace: BootTrace, out: TextIO) -> None:
    """Write the trace in the Chrome trace event format.

    Intervals become complete ("X") events on a "Phases" or "Main" track, PERF_EVENT points become instant events on
    an "Events" track, and the basic boot record fields become instant events on a "Milestones" track. Timestamps are
    in microseconds, as the format requires.

    Args:
        trace (BootTrace): The trace to write.
        out (TextIO): Destination.
    """
    tid = {name: number for number, name in CHROME_TRACKS}
    events: list[dict] = [{"name": "process_name", "ph": "M", "pid": 1, "args": {"name": "Firmware boot"}}]
    for number, name in CHROME_TRACKS:
        events.append({"name": "thread_name", "ph": "M", "pid": 1, "tid": number, "args": {"name": name}})
        events.append({"name": "thread_sort_index", "ph": "M", "pid": 1, "tid": number, "args": {"sort_index": number}})

    def us(ms: float) -> float:
        return round(ms * 1000.0, 3)

    def walk(interval: Interval) -> None:
        args = {"guid": interval.guid, "self_ms": round(interval.self_time, 6)}
        if interval.open:
            args["open"] = True
        if interval.clipped:
            args["clipped"] = True
        events.append(
            {
                "name": interval.name,
                "cat": interval.kind,
                "ph": "X",
                "ts": us(interval.start),
                "dur": us(interval.duration),
                "pid": 1,
                "tid": tid[interval.lane],
                "args": args,
            }
        )
        for child in interval.children:
            walk(child)

    for root in trace.phases + trace.main:
        walk(root)
    for track, instants in (("Events", trace.instants), ("Milestones", trace.milestones)):
        for instant in instants:
            events.append(
                {
                    "name": instant.name,
                    "ph": "i",
                    "s": "t",
                    "ts": us(instant.time),
                    "pid": 1,
                    "tid": tid[track],
                    "args": {"guid": instant.guid} if instant.guid else {},
                }
            )

    document = {
        "traceEvents": events,
        "displayTimeUnit": "ms",
        "otherData": {"model": trace.model, "uefiVersion": trace.uefi_version, "messages": trace.messages},
    }
    json.dump(document, out, indent=1)
