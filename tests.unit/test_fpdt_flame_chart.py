# @file test_fpdt_flame_chart.py
# Unit tests for the FPDT flame chart tool.
##
# Copyright (c) Microsoft Corporation
#
# SPDX-License-Identifier: BSD-2-Clause-Patent
##
"""Unit tests for the FPDT flame chart tool."""

import io
import json
import logging
import pathlib
import struct
import sys
import uuid
import xml.etree.ElementTree as ET
from typing import Iterator, Optional
from unittest import mock

import pytest
from edk2toolext.perf import fpdt_flame_chart
from edk2toolext.perf.fpdt_flame_chart import BootTrace, Interval, build_trace, build_tree, main, write_trace_events

PEI_CORE = "52C05B14-0B98-496C-BC3B-04B50211D680"
DXE_CORE = "23C9322F-2AF2-476A-BC4C-26BC88266C71"
BDS = "6D33944A-EC75-4855-A54D-809C75241F6C"
FAT = "961578FE-B6B7-44C3-AF35-6BC705CD2B1F"
PCI = "93B80004-9FB3-11D4-9A3A-0090273FC14D"
READY_TO_BOOT = "7CE88FB3-4BD7-4679-87A8-A8D8DEE50D2B"
ZERO = "00000000-0000-0000-0000-000000000000"
GUIDS = {PEI_CORE: "PeiCore", DXE_CORE: "DxeCore", BDS: "BdsDxe", FAT: "Fat", PCI: "PciBusDxe", READY_TO_BOOT: "gReady"}


def _rec(
    tag: str,
    pid: int,
    ms: float,
    guid: str = "",
    string: Optional[str] = None,
    qword: Optional[str] = None,
    guid2: Optional[str] = None,
) -> ET.Element:
    """Build one FBPT record element in the form that the fpdt_parser record classes return from to_xml()."""
    parts = [f'<ProgressID Value="0x{pid:X}" />', '<ApicID Value="0x0" />']
    parts.append(f'<Timestamp RawValue="0x0" ValueInMilliseconds="{ms:.6f}" />')
    if guid2 is not None:
        parts.append(f'<GUID1 Value="{guid}" /><GUID2 Value="{guid2}" />')
    else:
        parts.append(f'<GUID Value="{guid}" />')
    if qword is not None:
        parts.append(f'<Qword Value="{qword}" />')
    if string is not None:
        parts.append(f'<String Value="{string}" />')
    return ET.fromstring(f"<{tag}>{''.join(parts)}</{tag}>")


def _basic(**fields: float) -> ET.Element:
    """Build a basic boot performance record element with the given milestone times in milliseconds."""
    parts = "".join(f'<{tag} ValueInMilliseconds="{ms:.6f}" />' for tag, ms in fields.items())
    return ET.fromstring(f"<FirmwareBasicBootPerformanceEvent>{parts}</FirmwareBasicBootPerformanceEvent>")


def _names(intervals: list[Interval]) -> list[str]:
    return [i.name for i in intervals]


def test_entry_points_nest_inside_a_code_span() -> None:
    """A module entry point that runs inside a BDS code span becomes its child."""
    trace = build_trace(
        [
            _rec("DynamicStringEvent", 0x40, 10.0, BDS, "ConnectConsoles"),
            _rec("GuidEvent", 0x01, 12.0, FAT),
            _rec("GuidEvent", 0x02, 15.0, FAT),
            _rec("DynamicStringEvent", 0x41, 20.0, BDS, "ConnectConsoles"),
        ],
        GUIDS,
    )
    assert _names(trace.main) == ["BdsDxe: ConnectConsoles"]
    span = trace.main[0]
    assert _names(span.children) == ["Entry: Fat"]
    assert span.duration == pytest.approx(10.0)
    assert span.self_time == pytest.approx(7.0)
    assert trace.messages == []


def test_load_image_pairs_by_counter_and_takes_name_from_end() -> None:
    """LoadImage start records have a zero GUID; they pair with the end record by the QWORD load counter."""
    trace = build_trace(
        [
            _rec("GuidQwordEvent", 0x03, 1.0, ZERO, qword="0x1"),
            _rec("GuidQwordEvent", 0x03, 2.0, ZERO, qword="0x2"),
            _rec("GuidQwordEvent", 0x04, 3.0, PCI, qword="0x2"),
            _rec("GuidQwordEvent", 0x04, 5.0, FAT, qword="0x1"),
        ],
        GUIDS,
    )
    assert _names(trace.main) == ["Load: Fat"]
    assert _names(trace.main[0].children) == ["Load: PciBusDxe"]
    assert (trace.main[0].start, trace.main[0].end) == (1.0, 5.0)


def test_binding_start_pairs_by_driver_and_controller() -> None:
    """Two Start() calls of one driver on different controllers stay separate; the end record names the device."""
    trace = build_trace(
        [
            _rec("GuidQwordEvent", 0x05, 1.0, FAT, qword="0xA"),
            _rec("GuidQwordStringEvent", 0x06, 2.0, FAT, "PciRoot(0x0)/Sata(0x0)", qword="0xA"),
            _rec("GuidQwordEvent", 0x05, 3.0, FAT, qword="0xB"),
            _rec("GuidQwordStringEvent", 0x06, 4.0, FAT, "", qword="0xB"),
        ],
        GUIDS,
    )
    assert _names(trace.main) == ["Start: Fat on PciRoot(0x0)/Sata(0x0)", "Start: Fat on handle 0xB"]


def test_phases_are_roots_and_pair_across_modules() -> None:
    """Crossmodule records pair by string across modules, and the phase is the parent of the work inside it."""
    trace = build_trace(
        [
            _rec("DynamicStringEvent", 0x50, 1.0, PEI_CORE, "PEI"),
            _rec("DynamicStringEvent", 0x40, 1.0, PEI_CORE, "PreMem"),
            _rec("DynamicStringEvent", 0x41, 3.0, PEI_CORE, "PreMem"),
            _rec("DynamicStringEvent", 0x51, 4.0, DXE_CORE, "PEI"),
        ],
        GUIDS,
    )
    assert _names(trace.main) == ["PEI"]
    assert _names(trace.main[0].children) == ["PeiCore: PreMem"]


def test_repeated_phases_are_numbered_and_bound_the_work() -> None:
    """Each BDS phase after the first gets a number, and a span that crosses a phase boundary is clipped."""
    trace = build_trace(
        [
            _rec("DynamicStringEvent", 0x50, 1.0, BDS, "BDS"),
            _rec("DynamicStringEvent", 0x40, 2.0, BDS, "BdsAttempt"),
            _rec("DynamicStringEvent", 0x51, 3.0, BDS, "BDS"),
            _rec("DynamicStringEvent", 0x50, 3.0, BDS, "BDS"),
            _rec("DynamicStringEvent", 0x41, 4.0, BDS, "BdsAttempt"),
            _rec("DynamicStringEvent", 0x51, 5.0, BDS, "BDS"),
            _rec("DynamicStringEvent", 0x50, 5.0, BDS, "BDS"),
            _rec("GuidEvent", 0x01, 6.0, FAT),
            _rec("GuidEvent", 0x02, 7.0, FAT),
        ],
        GUIDS,
    )
    assert _names(trace.main) == ["BDS", "BDS #2", "BDS #3 (open)"]
    (attempt,) = trace.main[0].children
    assert attempt.clipped and attempt.end == 3.0
    assert _names(trace.main[2].children) == ["Entry: Fat"]


def test_partial_overlap_is_clipped_to_the_parent() -> None:
    """A span that ends after the span it started in is cut at the parent's end and reported."""
    trace = build_trace(
        [
            _rec("DynamicStringEvent", 0x40, 1.0, BDS, "Outer"),
            _rec("DynamicStringEvent", 0x40, 2.0, BDS, "Inner"),
            _rec("DynamicStringEvent", 0x41, 3.0, BDS, "Outer"),
            _rec("DynamicStringEvent", 0x41, 4.0, BDS, "Inner"),
        ],
        GUIDS,
    )
    inner = trace.main[0].children[0]
    assert inner.clipped
    assert inner.end == 3.0
    assert any("Clipped 'BdsDxe: Inner'" in m for m in trace.messages)


def test_unmatched_records_are_reported_and_open_starts_closed() -> None:
    """A start without an end is closed at the last timestamp; an end without a start is skipped."""
    trace = build_trace(
        [
            _rec("GuidEvent", 0x01, 1.0, BDS),
            _rec("DynamicStringEvent", 0x51, 2.0, BDS, "BDS"),
            _rec("GuidEvent", 0x01, 3.0, FAT),
            _rec("GuidEvent", 0x02, 9.0, FAT),
        ],
        GUIDS,
    )
    assert _names(trace.main) == ["Entry: BdsDxe (open)"]
    assert trace.main[0].open and trace.main[0].end == 9.0
    assert any("End record without a start" in m for m in trace.messages)
    assert any("Start record without an end" in m for m in trace.messages)


def test_events_signals_and_milestones() -> None:
    """PERF_EVENT records become instants, signals pair on both GUIDs, and zero milestones are dropped."""
    trace = build_trace(
        [
            _basic(ResetEnd=0.0, OSLoaderLoadImageStart=7.0),
            _rec("DynamicStringEvent", 0x00, 0.5, PEI_CORE, "SEC"),
            _rec("DualGuidStringEvent", 0x10, 1.0, BDS, "EfiBootManagerBoot", guid2=READY_TO_BOOT),
            _rec("DualGuidStringEvent", 0x11, 2.0, BDS, "EfiBootManagerBoot", guid2=READY_TO_BOOT),
        ],
        GUIDS,
    )
    assert [(i.name, i.time) for i in trace.instants] == [("PeiCore: SEC", 0.5)]
    assert _names(trace.main) == ["Signal: gReady (EfiBootManagerBoot)"]
    assert [(m.name, m.time) for m in trace.milestones] == [("OS loader LoadImage", 7.0)]


def test_names_fall_back_to_guids() -> None:
    """Without a GUID map, frames are named by GUID."""
    trace = build_trace([_rec("GuidEvent", 0x01, 1.0, FAT), _rec("GuidEvent", 0x02, 4.0, FAT)])
    assert _names(trace.main) == [f"Entry: {FAT}"]


def test_missing_guid_and_string_are_named_unknown() -> None:
    """A record without a GUID or a string gets UNKNOWN in its name instead of an empty field."""
    trace = build_trace(
        [
            _rec("DynamicStringEvent", 0x50, 1.0, PEI_CORE),
            _rec("DynamicStringEvent", 0x51, 9.0, DXE_CORE),
            _rec("GuidEvent", 0x01, 2.0, ""),
            _rec("GuidEvent", 0x02, 3.0, ""),
            _rec("DualGuidStringEvent", 0x10, 4.0, BDS, guid2=""),
            _rec("DualGuidStringEvent", 0x11, 5.0, BDS, guid2=""),
        ],
        GUIDS,
    )
    assert _names(trace.main) == ["UNKNOWN"]
    assert _names(trace.main[0].children) == ["Entry: UNKNOWN", "Signal: UNKNOWN (UNKNOWN)"]


def test_custom_progress_ids_pair_by_low_nibble() -> None:
    """Custom IDs from PERF_START_EX use low nibble 0 for the start and non-zero for the end."""
    assert fpdt_flame_chart._start_id(0x1230) == (0x1230, True)
    assert fpdt_flame_chart._start_id(0x1231) == (0x1230, False)
    assert fpdt_flame_chart._start_id(0x05) == (0x05, True)
    assert fpdt_flame_chart._start_id(0x06) == (0x05, False)


def test_build_tree_keeps_touching_intervals_as_siblings() -> None:
    """An interval that starts exactly when the previous one ends is its sibling, not its child."""
    a = Interval("a", "Inmodule", 0.0, 5.0)
    b = Interval("b", "Inmodule", 5.0, 8.0)
    roots = build_tree([b, a], [])
    assert _names(roots) == ["a", "b"]


def test_trace_events_tracks_events_and_milestones() -> None:
    """Intervals go to the Main track in microseconds, phases first; events and milestones are instants."""
    trace = build_trace(
        [
            _basic(ResetEnd=0.0, OSLoaderStartImageStart=8.5),
            _rec("DynamicStringEvent", 0x50, 0.0, PEI_CORE, "PEI"),
            _rec("DynamicStringEvent", 0x00, 0.5, PEI_CORE, "SEC"),
            _rec("DynamicStringEvent", 0x51, 1.0, DXE_CORE, "PEI"),
            _rec("DynamicStringEvent", 0x40, 2.0, BDS, "Connect"),
            _rec("GuidQwordEvent", 0x05, 3.0, FAT, qword="0xA"),
            _rec("GuidQwordStringEvent", 0x06, 4.0, FAT, "", qword="0xA"),
            _rec("GuidQwordEvent", 0x05, 5.0, FAT, qword="0xA"),
            _rec("GuidQwordStringEvent", 0x06, 7.0, FAT, "", qword="0xA"),
            _rec("DynamicStringEvent", 0x41, 9.0, BDS, "Connect"),
        ],
        GUIDS,
        model="TestModel",
        uefi_version="1.0",
    )
    out = io.StringIO()
    write_trace_events(trace, out)
    document = json.loads(out.getvalue())
    events = document["traceEvents"]

    tracks = {e["tid"]: e["args"]["name"] for e in events if e["name"] == "thread_name"}
    assert tracks == {1: "Main", 2: "Events", 3: "Milestones"}

    complete = [e for e in events if e["ph"] == "X"]
    assert [(e["name"], tracks[e["tid"]], e["ts"], e["dur"]) for e in complete] == [
        ("PEI", "Main", 0.0, 1000.0),
        ("BdsDxe: Connect", "Main", 2000.0, 7000.0),
        ("Start: Fat on handle 0xA", "Main", 3000.0, 1000.0),
        ("Start: Fat on handle 0xA", "Main", 5000.0, 2000.0),
    ]
    assert complete[1]["args"] == {"guid": BDS, "self_ms": 4.0}
    # The developer tools read only "I" as an instant event, not the equivalent "i".
    instants = [(e["name"], tracks[e["tid"]], e["ts"]) for e in events if e["ph"] == "I"]
    assert instants == [("PeiCore: SEC", "Events", 500.0), ("OS loader StartImage", "Milestones", 8500.0)]
    assert document["otherData"]["model"] == "TestModel"


def test_trace_events_flags_open_and_clipped_intervals() -> None:
    """Intervals whose times were adjusted carry a flag, so a viewer can tell them from measured ones."""
    trace = BootTrace()
    trace.main.append(Interval("a", "Inmodule", 0.0, 2.0, open=True, clipped=True))
    out = io.StringIO()
    write_trace_events(trace, out)
    (event,) = [e for e in json.loads(out.getvalue())["traceEvents"] if e["ph"] == "X"]
    assert event["args"]["open"] is True and event["args"]["clipped"] is True


windows_only = pytest.mark.skipif(sys.platform != "win32", reason="fpdt_parser decodes the binary and needs Windows")


@pytest.fixture
def run_main() -> Iterator:
    """Run main() with the given arguments, and remove the log handlers it adds afterwards."""
    root_logger = logging.getLogger("")
    original_handlers = list(root_logger.handlers)
    original_level = root_logger.level

    def run(*args: str) -> int:
        with mock.patch("sys.argv", ["fpdt_flame_chart", *args]):
            return main()

    yield run
    for handler in list(root_logger.handlers):
        if handler not in original_handlers:
            root_logger.removeHandler(handler)
    root_logger.setLevel(original_level)


def _entry_point_records(guid: str = FAT) -> str:
    """Return one entry point start and end record as the XML that fpdt_parser -x writes."""
    return "".join(
        ET.tostring(_rec("GuidEvent", pid, ms, guid), encoding="unicode") for pid, ms in ((1, 1.0), (2, 4.5))
    )


def _write_xml(path: pathlib.Path, records: str) -> str:
    path.write_text(
        f'<FpdtParserData><UEFIVersion Value="1.2.3" /><Model Value="TestModel" /><Fbpt>{records}</Fbpt>'
        "</FpdtParserData>",
        encoding="utf-8",
    )
    return str(path)


def _complete_events(trace_path: pathlib.Path) -> tuple[list[dict], dict]:
    document = json.loads(trace_path.read_text(encoding="utf-8"))
    return [e for e in document["traceEvents"] if e["ph"] == "X"], document["otherData"]


def _fbpt_bin(guid: str = FAT) -> bytes:
    """Build an FBPT binary with one entry point start and end record, as GUID event records (type 0x1010)."""
    body = b""
    for progress_id, timestamp_ns in ((0x1, 1_000_000), (0x2, 4_500_000)):
        contents = struct.pack("=HIQ", progress_id, 0, timestamp_ns) + uuid.UUID(guid).bytes_le
        body += struct.pack("=HBB", 0x1010, 4 + len(contents), 2) + contents
    return struct.pack("=4sI", b"FBPT", 8 + len(body)) + body


def test_main_writes_trace_from_xml(tmp_path: pathlib.Path, run_main: callable) -> None:
    """The records in the fpdt_parser XML become a trace that carries the model, version and tool version."""
    xml_path = _write_xml(tmp_path / "boot.xml", _entry_point_records())
    assert run_main("-i", xml_path, "-o", str(tmp_path / "boot.trace.json")) == 0

    (event,), other = _complete_events(tmp_path / "boot.trace.json")
    assert (event["name"], event["ts"], event["dur"]) == (f"Entry: {FAT}", 1000.0, 3500.0)
    assert (other["model"], other["uefiVersion"]) == ("TestModel", "1.2.3")
    assert other["fpdtFlameChartVersion"] == fpdt_flame_chart.FPDT_FLAME_CHART_VER


def test_main_names_modules_from_source_tree(tmp_path: pathlib.Path, run_main: callable) -> None:
    """-s names modules by the BASE_NAME of their INF file."""
    src_tree = tmp_path / "src"
    src_tree.mkdir()
    (src_tree / "Fat.inf").write_text(f"[Defines]\n  BASE_NAME = Fat\n  FILE_GUID = {FAT}\n", encoding="utf-8")
    xml_path = _write_xml(tmp_path / "boot.xml", _entry_point_records())

    assert run_main("-i", xml_path, "-o", str(tmp_path / "boot.trace.json"), "-s", str(src_tree)) == 0
    (event,), _ = _complete_events(tmp_path / "boot.trace.json")
    assert event["name"] == "Entry: Fat"


def test_main_logs_pairing_problems_as_warnings(
    tmp_path: pathlib.Path, run_main: callable, caplog: pytest.LogCaptureFixture
) -> None:
    """Records that could not be paired are logged as warnings after a line that explains them."""
    start_only = ET.tostring(_rec("GuidEvent", 0x1, 1.0, FAT), encoding="unicode")
    xml_path = _write_xml(tmp_path / "boot.xml", start_only)

    with caplog.at_level(logging.WARNING):
        assert run_main("-i", xml_path, "-o", str(tmp_path / "boot.trace.json")) == 0
    warnings = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 2
    assert "1 problem(s) found while pairing FBPT records" in warnings[0]
    assert "Start record without an end" in warnings[1]


def test_main_rejects_missing_input_file(tmp_path: pathlib.Path, run_main: callable) -> None:
    """A missing input file returns an error and writes no trace."""
    assert run_main("-i", str(tmp_path / "missing.xml"), "-o", str(tmp_path / "boot.trace.json")) == -2
    assert run_main("-b", str(tmp_path / "missing.bin"), "-o", str(tmp_path / "boot.trace.json")) == -3
    assert not (tmp_path / "boot.trace.json").exists()


@windows_only
def test_main_decodes_fbpt_binary(tmp_path: pathlib.Path, run_main: callable) -> None:
    """-b decodes the binary with fpdt_parser and takes the model and version from the file name."""
    bin_path = tmp_path / "FBPT_TestModel_1.2.3.bin"
    bin_path.write_bytes(_fbpt_bin())

    assert run_main("-b", str(bin_path), "-o", str(tmp_path / "boot.trace.json")) == 0
    (event,), other = _complete_events(tmp_path / "boot.trace.json")
    assert (event["name"], event["ts"], event["dur"]) == (f"Entry: {FAT}", 1000.0, 3500.0)
    assert (other["model"], other["uefiVersion"]) == ("TestModel", "1.2.3")


@windows_only
def test_main_reads_fbpt_of_running_system(tmp_path: pathlib.Path, run_main: callable) -> None:
    """Without -i or -b, the FBPT of the running system is read and the model and version come from WMI."""
    from edk2toolext.perf import fpdt_parser

    table = mock.Mock()
    table.get_fbpt.return_value = (0, mock.Mock(raw=_fbpt_bin()))
    with (
        mock.patch.object(fpdt_parser, "SystemFirmwareTable", return_value=table),
        mock.patch.object(fpdt_parser, "get_uefi_version", return_value="9.8.7"),
        mock.patch.object(fpdt_parser, "get_model", return_value="LiveModel"),
    ):
        assert run_main("-o", str(tmp_path / "boot.trace.json")) == 0
    (event,), other = _complete_events(tmp_path / "boot.trace.json")
    assert event["name"] == f"Entry: {FAT}"
    assert (other["model"], other["uefiVersion"]) == ("LiveModel", "9.8.7")


@windows_only
def test_main_without_wmi_writes_unknown_model(tmp_path: pathlib.Path, run_main: callable) -> None:
    """Without the optional wmi package, the trace is still written, with an unknown model and version."""
    from edk2toolext.perf import fpdt_parser

    table = mock.Mock()
    table.get_fbpt.return_value = (0, mock.Mock(raw=_fbpt_bin()))
    with (
        mock.patch.object(fpdt_parser, "SystemFirmwareTable", return_value=table),
        mock.patch.object(fpdt_parser, "get_uefi_version", side_effect=ImportError("No module named 'wmi'")),
    ):
        assert run_main("-o", str(tmp_path / "boot.trace.json")) == 0
    _, other = _complete_events(tmp_path / "boot.trace.json")
    assert (other["model"], other["uefiVersion"]) == ("Unknown", "Unknown")
