# @file test_fpdt_trace.py
# Unit tests for the FPDT boot trace builder.
##
# Copyright (c) Microsoft Corporation
#
# SPDX-License-Identifier: BSD-2-Clause-Patent
##
"""Unit tests for the FPDT boot trace builder."""

import io
import json
import xml.etree.ElementTree as ET
from typing import Optional

import pytest
from edk2toolext.perf import fpdt_trace
from edk2toolext.perf.fpdt_trace import BootTrace, Interval, build_trace, build_tree, write_chrome_trace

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


def test_phases_go_to_their_own_lane_and_pair_across_modules() -> None:
    """Crossmodule records pair by string even though start and end come from different modules."""
    trace = build_trace(
        [
            _rec("DynamicStringEvent", 0x50, 1.0, PEI_CORE, "PEI"),
            _rec("DynamicStringEvent", 0x40, 2.0, PEI_CORE, "PreMem"),
            _rec("DynamicStringEvent", 0x41, 3.0, PEI_CORE, "PreMem"),
            _rec("DynamicStringEvent", 0x51, 4.0, DXE_CORE, "PEI"),
        ],
        GUIDS,
    )
    assert _names(trace.phases) == ["PEI"]
    assert trace.phases[0].lane == fpdt_trace.LANE_PHASES
    assert _names(trace.main) == ["PeiCore: PreMem"]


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
    assert trace.phases == []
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


def test_custom_progress_ids_pair_by_low_nibble() -> None:
    """Custom IDs from PERF_START_EX use low nibble 0 for the start and non-zero for the end."""
    assert fpdt_trace._start_id(0x1230) == (0x1230, True)
    assert fpdt_trace._start_id(0x1231) == (0x1230, False)
    assert fpdt_trace._start_id(0x05) == (0x05, True)
    assert fpdt_trace._start_id(0x06) == (0x05, False)


def test_build_tree_keeps_touching_intervals_as_siblings() -> None:
    """An interval that starts exactly when the previous one ends is its sibling, not its child."""
    a = Interval("a", "Inmodule", 0.0, 5.0)
    b = Interval("b", "Inmodule", 5.0, 8.0)
    roots = build_tree([b, a], [])
    assert _names(roots) == ["a", "b"]


def test_chrome_trace_tracks_events_and_milestones() -> None:
    """Intervals go to the Phases and Main tracks in microseconds; events and milestones are instants."""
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
    write_chrome_trace(trace, out)
    document = json.loads(out.getvalue())
    events = document["traceEvents"]

    tracks = {e["tid"]: e["args"]["name"] for e in events if e["name"] == "thread_name"}
    assert tracks == {1: "Phases", 2: "Main", 3: "Events", 4: "Milestones"}

    complete = [e for e in events if e["ph"] == "X"]
    assert [(e["name"], tracks[e["tid"]], e["ts"], e["dur"]) for e in complete] == [
        ("PEI", "Phases", 0.0, 1000.0),
        ("BdsDxe: Connect", "Main", 2000.0, 7000.0),
        ("Start: Fat on handle 0xA", "Main", 3000.0, 1000.0),
        ("Start: Fat on handle 0xA", "Main", 5000.0, 2000.0),
    ]
    assert complete[1]["args"] == {"guid": BDS, "self_ms": 4.0}
    instants = [(e["name"], tracks[e["tid"]], e["ts"]) for e in events if e["ph"] == "i"]
    assert instants == [("PeiCore: SEC", "Events", 500.0), ("OS loader StartImage", "Milestones", 8500.0)]
    assert document["otherData"]["model"] == "TestModel"


def test_chrome_trace_flags_open_and_clipped_intervals() -> None:
    """Intervals whose times were adjusted carry a flag, so a viewer can tell them from measured ones."""
    trace = BootTrace(main=[Interval("a", "Inmodule", 0.0, 2.0, open=True, clipped=True)])
    out = io.StringIO()
    write_chrome_trace(trace, out)
    (event,) = [e for e in json.loads(out.getvalue())["traceEvents"] if e["ph"] == "X"]
    assert event["args"]["open"] is True and event["args"]["clipped"] is True
