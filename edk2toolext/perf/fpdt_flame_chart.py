"""FPDT Flame Chart Tool.

Copyright (c) Microsoft Corporation
SPDX-License-Identifier: BSD-2-Clause-Patent

Builds a timeline of the firmware boot from Firmware Basic Boot Performance Table (FBPT) records and writes it as a
trace event file (the Chrome trace event format). The Performance tab of the Chrome and Edge developer tools draws the
file as a flame chart.

The FBPT is a trace: each measurement is a start record and an end record. This tool pairs the records into
intervals and nests every interval under the interval that contains it. It reads the records from the XML file that
`fpdt_parser -x` writes, from an FBPT binary file, or from the running system. The binary is decoded by fpdt_parser,
which runs only on Windows, so only the XML input works on other platforms.

Functions:
    build_trace(records: Iterable[ET.Element], guids: dict, model: str, uefi_version: str) -> BootTrace:
        Pair FBPT records, given as the children of the Fbpt element in the fpdt_parser XML, into nested interval trees.
    build_tree(intervals: list[Interval], messages: list[str]) -> list[Interval]:
        Nest each interval under the innermost interval that contains it.
    write_trace_events(trace: BootTrace, out: TextIO) -> None:
        Write the trees, events and milestones in the trace event format.
    main() -> int:
        Command line entry point.

Command-line Arguments:
    -o, --output_trace: Name of the output trace event file (JSON).
    -i, --input_xml_file: XML file written by fpdt_parser -x.
    -b, --input_bin: FBPT binary file, named FBPT_<ModelName>_<UefiVersion>.bin.
    -s, --src_tree_root: Root(s) of UEFI code trees to scan for module names.
    Without -i or -b, the FBPT of the running system is read (Windows, administrator).

Example:
    python fpdt_flame_chart.py -i boot.xml -o boot.trace.json -s MyPlatform MU_BASECORE
"""

import argparse
import io
import json
import logging
import os
import sys
import xml.etree.ElementTree as ET
from types import SimpleNamespace
from typing import BinaryIO, Iterable, Optional, TextIO

from edk2toolext.perf import perf_report_generator
from edk2toolext.perf.perf_report_generator import parse_source_tree

FPDT_FLAME_CHART_VER = "1.01"

# Labels for the start progress IDs defined in MdePkg/Include/Library/PerformanceLib.h, shared with the HTML report.
# The matching end ID is the start ID + 1.
PROGRESS_ID_KIND = {
    int(progress_id, 16): label for progress_id, label in perf_report_generator.PROGRESS_ID_LABEL_DICT.items()
}
EVENT_PROGRESS_ID = int(perf_report_generator.EVENT_PROGRESS_ID, 16)

# Phase spans (PEI, DXE, BDS) start in one module and end in another. They are the roots of the Main tree, so the
# Performance tab draws them as the top row and its call tree totals the work in each phase. A span that crosses a
# phase boundary is clipped to the phase end.
PHASE_KIND = "Crossmodule"

# Shown in place of a GUID or string that the record does not have.
UNKNOWN = "UNKNOWN"

BASIC_BOOT_FIELDS = (
    ("ResetEnd", "Reset end"),
    ("OSLoaderLoadImageStart", "OS loader LoadImage"),
    ("OSLoaderStartImageStart", "OS loader StartImage"),
    ("ExitBootServicesEntry", "ExitBootServices entry"),
    ("ExitBootServicesExit", "ExitBootServices exit"),
)

# Track (thread) IDs and names for the trace event format. The Performance tab shows the busiest track first.
TRACKS = ((1, "Main"), (2, "Events"), (3, "Milestones"))


class Interval:
    """A paired start and end record, and the intervals nested inside it.

    Attributes:
        name (str): Display name, for example "Entry: BdsDxe".
        kind (str): Measurement type, for example "Entrypoint" or "BindingStart".
        start (float): Start time in milliseconds.
        end (float): End time in milliseconds.
        guid (str): GUID of the module (or of the caller for event records).
        open (bool): True if no end record was found and the interval was closed at the end of the trace.
        clipped (bool): True if the interval ended after its parent and was cut at the parent's end.
        children (list[Interval]): Intervals nested inside this one, in start order.
    """

    def __init__(
        self,
        name: str,
        kind: str,
        start: float,
        end: float,
        guid: str = "",
        open: bool = False,
        clipped: bool = False,
    ) -> None:
        """Create an interval with no children."""
        self.name = name
        self.kind = kind
        self.start = start
        self.end = end
        self.guid = guid
        self.open = open
        self.clipped = clipped
        self.children: list[Interval] = []

    @property
    def duration(self) -> float:
        """Length of the interval in milliseconds."""
        return self.end - self.start

    @property
    def self_time(self) -> float:
        """Time in the interval that no child covers, in milliseconds."""
        return max(0.0, self.duration - sum(child.duration for child in self.children))


class Instant:
    """A single point in time (PERF_EVENT, or a basic boot record milestone)."""

    def __init__(self, name: str, time: float, guid: str = "") -> None:
        """Create an instant at the given time in milliseconds."""
        self.name = name
        self.time = time
        self.guid = guid


class BootTrace:
    """Everything built from one FBPT.

    Attributes:
        main (list[Interval]): Roots of the interval tree. Phases (PEI, DXE, BDS) are roots, with the module work and
            code spans nested under them.
        instants (list[Instant]): PERF_EVENT points.
        milestones (list[Instant]): Non-zero fields of the basic boot performance record.
        messages (list[str]): Records that could not be paired or had to be adjusted.
        model (str): Model name of the system.
        uefi_version (str): UEFI version of the system.
    """

    def __init__(self, model: str = "", uefi_version: str = "") -> None:
        """Create an empty trace for the given system."""
        self.main: list[Interval] = []
        self.instants: list[Instant] = []
        self.milestones: list[Instant] = []
        self.messages: list[str] = []
        self.model = model
        self.uefi_version = uefi_version


def _start_id(progress_id: int) -> tuple[int, bool]:
    """Return the start progress ID that the given ID belongs to, and whether the given ID is a start.

    Core IDs 0x01-0x0F use odd = start and even = end. Other IDs, including custom IDs from PERF_START_EX, use a low
    nibble of 0 for the start and a non-zero low nibble for the end.
    """
    if progress_id < 0x10:
        return (progress_id, True) if progress_id % 2 == 1 else (progress_id - 1, False)
    return progress_id & 0xFFF0, (progress_id & 0x000F) == 0


def _value(record: ET.Element, tag: str) -> Optional[str]:
    """Return the Value attribute of the child element, or None if the element or its value is missing or empty."""
    element = record.find(tag)
    return (element.attrib.get("Value") or None) if element is not None else None


def _guid(record: ET.Element) -> Optional[str]:
    """Return the module GUID of the record: GUID, or GUID1 for records that carry two GUIDs."""
    return _value(record, "GUID") or _value(record, "GUID1")


def _name(guids: dict[str, str], guid: Optional[str]) -> str:
    """Return the name of the GUID from the source tree, the GUID itself if it has no name, or UNKNOWN if None."""
    return guids.get(guid.upper(), guid) if guid else UNKNOWN


def _pair_key(kind: str, record: ET.Element) -> tuple:
    """Return the fields that a start record and its end record share for this kind of measurement."""
    guid = _guid(record)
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
    module = _name(guids, _guid(end) or _guid(start))
    string = _value(start, "String") or _value(end, "String")
    if kind == "Entrypoint":
        return f"Entry: {module}"
    if kind == "LoadImage":
        return f"Load: {module}"
    if kind.startswith("Binding"):
        action = kind[len("Binding") :]
        device = _value(end, "String") or f"handle {_value(start, 'Qword') or UNKNOWN}"
        return f"{action}: {module} on {device}"
    if kind == "EventSignal":
        return f"Signal: {_name(guids, _value(start, 'GUID2'))} ({string or UNKNOWN})"
    if kind == "Callback":
        return f"Callback: {string or UNKNOWN} ({_name(guids, _value(start, 'GUID2'))})"
    if kind == PHASE_KIND:
        return string or UNKNOWN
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
            trace.instants.append(Instant(f"{module}: {string}" if string else module, time, guid or ""))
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
                guid=_guid(record) or "",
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
                    guid=_guid(start) or "",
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
        intervals (list[Interval]): Intervals to nest.
        messages (list[str]): List that receives a message for each clipped interval.

    Returns:
        list[Interval]: The root intervals, in start order.
    """
    roots: list[Interval] = []
    stack: list[Interval] = []
    # A phase that starts together with another interval becomes its parent, so phases stay at the top.
    for interval in sorted(intervals, key=lambda i: (i.start, i.kind != PHASE_KIND, -i.end)):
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
        records (Iterable[ET.Element]): FBPT records in table order, as the children of the Fbpt element in the XML
            file that fpdt_parser writes.
        guids (dict[str, str]): Optional map of upper-case GUID strings to names.
        model (str): Model name of the system.
        uefi_version (str): UEFI version of the system.

    Returns:
        BootTrace: The interval tree, instants, milestones and messages.
    """
    guids = guids or {}
    trace = BootTrace(model=model, uefi_version=uefi_version)
    intervals = _pair_records(records, guids, trace)
    _number_repeated_phases(intervals)
    trace.main = build_tree(intervals, trace.messages)
    trace.instants.sort(key=lambda i: i.time)
    return trace


def _number_repeated_phases(intervals: list[Interval]) -> None:
    """Add "#2", "#3", ... to the second and later phases of the same name, in start order.

    BDS ends its phase and starts a new one before it starts each boot option image, so one boot has several BDS
    phases. A call tree view merges root frames that share a name, which would add them up into one BDS total.
    """
    seen: dict[str, int] = {}
    for interval in sorted((i for i in intervals if i.kind == PHASE_KIND), key=lambda i: i.start):
        suffix = " (open)" if interval.open else ""
        base = interval.name.removesuffix(suffix)
        seen[base] = seen.get(base, 0) + 1
        if seen[base] > 1:
            interval.name = f"{base} #{seen[base]}{suffix}"


def write_trace_events(trace: BootTrace, out: TextIO) -> None:
    """Write the trace in the trace event format.

    Intervals become complete ("X") events on a "Main" track, PERF_EVENT points become instant ("I") events on an
    "Events" track, and the basic boot record fields become instant events on a "Milestones" track. Timestamps are in
    microseconds, as the format requires.

    Args:
        trace (BootTrace): The trace to write.
        out (TextIO): Destination.
    """
    tid = {name: number for number, name in TRACKS}
    events: list[dict] = [{"name": "process_name", "ph": "M", "pid": 1, "args": {"name": "Firmware boot"}}]
    for number, name in TRACKS:
        events.append({"name": "thread_name", "ph": "M", "pid": 1, "tid": number, "args": {"name": name}})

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
                "tid": tid["Main"],
                "args": args,
            }
        )
        for child in interval.children:
            walk(child)

    for root in trace.main:
        walk(root)
    for track, instants in (("Events", trace.instants), ("Milestones", trace.milestones)):
        for instant in instants:
            # "I" rather than the equivalent "i": the Performance tab of the Chrome and Edge developer tools reads
            # only "I", and drops a track that has nothing else.
            events.append(
                {
                    "name": instant.name,
                    "ph": "I",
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
        "otherData": {
            "model": trace.model,
            "uefiVersion": trace.uefi_version,
            "fpdtFlameChartVersion": FPDT_FLAME_CHART_VER,
            "messages": trace.messages,
        },
    }
    json.dump(document, out, indent=1)


def read_xml_records(input_xml_file: str) -> tuple[list[ET.Element], str, str]:
    """Read the FBPT records, the UEFI version and the model from the XML file that fpdt_parser -x writes.

    Args:
        input_xml_file (str): Path of the XML file.

    Returns:
        tuple[list[ET.Element], str, str]: The records, the UEFI version and the model.
    """
    root = ET.parse(input_xml_file).getroot()
    fbpt = root.find("Fbpt")
    uefi_version = root.find("UEFIVersion")
    model = root.find("Model")
    return (
        list(fbpt) if fbpt is not None else [],
        uefi_version.attrib.get("Value", "") if uefi_version is not None else "",
        model.attrib.get("Value", "") if model is not None else "",
    )


def read_bin_records(input_fbpt_bin: Optional[str]) -> tuple[list[ET.Element], str, str]:
    """Decode the FBPT records with fpdt_parser, and get the UEFI version and the model.

    Args:
        input_fbpt_bin (str | None): Path of an FBPT binary file named FBPT_<ModelName>_<UefiVersion>.bin, or None to
            read the FBPT of the running system.

    Returns:
        tuple[list[ET.Element], str, str]: The records, as the XML elements that fpdt_parser writes, the UEFI version
            and the model.

    Raises:
        EnvironmentError: If the FBPT of the running system cannot be read.
        ValueError: If the FBPT cannot be decoded.
    """
    # fpdt_parser imports ctypes.windll, which exists only on Windows, so it is imported only when it is needed.
    from edk2toolext.perf import fpdt_parser

    if input_fbpt_bin is None:
        (status, fbpt_buffer) = fpdt_parser.SystemFirmwareTable().get_fbpt()
        if status != 0:
            raise EnvironmentError("Cannot read the FBPT of the running system; run as administrator on Windows")
        fbpt_file: BinaryIO = io.BytesIO(fbpt_buffer.raw)
    else:
        fbpt_file = open(input_fbpt_bin, "rb")

    with fbpt_file:
        fbpt_file.read(fpdt_parser.FwBasicBootPerformanceTableHeader.size)
        records: list = []
        if fpdt_parser.fbpt_parsing_factory(fbpt_file, records) != 0:
            raise ValueError("Failed to parse FBPT: binary data is malformed or unsupported")

    try:
        # ParserApp.get_uefi_version_model reads only options.input_fbpt_bin. Building a ParserApp would parse the
        # command line and open its output files, so the method is called with just that option.
        app = SimpleNamespace(options=SimpleNamespace(input_fbpt_bin=input_fbpt_bin))
        (uefi_version, model) = fpdt_parser.ParserApp.get_uefi_version_model(app)
    except ImportError as e:
        # The running system's model and version come from WMI, which is in the optional "perf" extra.
        logging.warning(f"Model and UEFI version are unknown: {e}. Install edk2-pytool-extensions[perf] to read them")
        (uefi_version, model) = ("Unknown", "Unknown")
    return ([record.to_xml() for record in records], uefi_version, model)


def parse_arguments() -> argparse.Namespace:
    """Parse command-line arguments.

    Returns:
        argparse.Namespace: Parsed command-line arguments.
    """
    parser = argparse.ArgumentParser(
        description="Write the FBPT as a trace event file that Edge and Chrome DevTools draw as a flame chart"
    )
    parser.add_argument(
        "-o", "--output_trace", dest="output_trace_file", required=True, help="Name of the output trace event file"
    )
    source = parser.add_mutually_exclusive_group()
    source.add_argument("-i", "--input_xml_file", help="XML file written by fpdt_parser -x", default=None)
    source.add_argument(
        "-b",
        "--input_bin",
        dest="input_fbpt_bin",
        help="FBPT binary file, named FBPT_<ModelName>_<UefiVersion>.bin. Without -i or -b, the running system's FBPT "
        "is read",
        default=None,
    )
    parser.add_argument(
        "-s", "--src_tree_root", help="Root(s) of UEFI code trees to scan for module names", nargs="*", default=None
    )
    return parser.parse_args()


def main() -> int:
    """Read the FBPT records, pair them and write them as a trace event file.

    Returns:
        int: 0 on success, or a negative value if an input or output parameter is invalid.
    """
    logger = logging.getLogger("")
    logger.setLevel(logging.INFO)
    if not any(getattr(h, "_fpdt_flame_chart_console", False) for h in logger.handlers):
        console = logging.StreamHandler()
        console.setLevel(logging.WARNING)
        console.setFormatter(logging.Formatter("%(levelname)s - %(message)s"))
        console._fpdt_flame_chart_console = True
        logger.addHandler(console)

    options = parse_arguments()
    if len(options.output_trace_file) < 2:
        logging.critical("The output trace file parameter is invalid")
        return -1
    if options.input_xml_file is not None and not os.path.isfile(options.input_xml_file):
        logging.critical(f"Input XML file not found: {options.input_xml_file}")
        return -2
    if options.input_fbpt_bin is not None and not os.path.isfile(options.input_fbpt_bin):
        logging.critical(f"Input binary file not found: {options.input_fbpt_bin}")
        return -3

    if options.input_xml_file is not None:
        (records, uefi_version, model) = read_xml_records(options.input_xml_file)
    else:
        (records, uefi_version, model) = read_bin_records(options.input_fbpt_bin)

    guids: dict[str, str] = {}
    if options.src_tree_root:
        parse_source_tree(options.src_tree_root, guids)

    trace = build_trace(records, guids, model=model, uefi_version=uefi_version)
    if trace.messages:
        logging.warning(f"{len(trace.messages)} problem(s) found while pairing FBPT records for the flame chart:")
        for message in trace.messages:
            logging.warning(f"  {message}")

    with open(options.output_trace_file, "w", encoding="utf-8", newline="\n") as trace_file:
        write_trace_events(trace, trace_file)
    logging.critical(f"Wrote {options.output_trace_file}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
