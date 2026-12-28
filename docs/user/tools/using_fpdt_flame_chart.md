# FPDT Flame Chart Tool

## Overview

The Firmware Basic Boot Performance Table (FBPT) is a trace: each measurement is a start record and an end record. The
`fpdt_flame_chart.py` tool pairs each start record with its end record and writes the pairs as a trace event file, in
the [Chrome trace event format](https://docs.google.com/document/d/1CvAClvFfyA5R-PhYUmn5OOQtYMH4h6I0nSsKchNAySU). Open
the file in the Performance tab of the Edge or Chrome developer tools.
Each measurement is drawn as a bar at the time it ran, and a measurement that ran inside another one is drawn below it,
so the boot reads as a flame chart. The slowest drivers are the widest bars, and you can zoom in on any part of the boot
and click a bar to see its time.

## How to Use

### Prerequisites

- Ensure you have Python installed on your system.
- An FBPT, in one of these forms:
  - The XML file that `fpdt_parser.py -x` writes. This works on any platform.
  - An FBPT binary file, named `FBPT_<ModelName>_<UefiVersion>.bin` as for `fpdt_parser.py -b`. The binary is decoded
    by `fpdt_parser.py`, so this needs Windows. `FbptDump.efi` captures this file from the UEFI shell; see
    [Capture the FBPT Binary from the UEFI Shell](using_fpdt_parser.md#capture-the-fbpt-binary-from-the-uefi-shell).
  - Neither: the tool reads the FBPT of the running system. This needs Windows and may need administrative privileges.
    The model name and UEFI version are read with WMI, which needs the optional `perf` extra
    (`pip install edk2-pytool-extensions[perf]`). Without it, both are written as `Unknown`.

### Command-Line Arguments

The `fpdt_flame_chart.py` tool accepts the following arguments:

- `-o` or `--output_trace`: Specifies the name of the output trace event file (JSON), for example `boot.trace.json`.
  Required.
- `-i` or `--input_xml_file`: Specifies the path to the XML file that `fpdt_parser.py -x` wrote.
- `-b` or `--input_bin`: Specifies the name of the input FBPT binary file. The model name and UEFI version in the trace
  are taken from the file name.
- `-s` or `--src_tree_root`: One or more roots of UEFI code trees. The tool scans their DEC, INF and FDF files for
  GUIDs and uses the names it finds, so a bar reads "Entry: PlatformPei" instead of a GUID. Without it, modules are
  named by GUID.

`-i` and `-b` cannot be used together. Without either, the FBPT of the running system is read.

### Generate the Trace

From the XML file that `fpdt_parser.py` writes:

```cmd
python fpdt_parser.py -b "FBPT_MyDevice_1.2.3.bin" -x boot.xml
python fpdt_flame_chart.py -i boot.xml -o boot.trace.json -s C:\src\MyPlatform C:\src\MU_BASECORE
```

From an FBPT binary file directly:

```cmd
python fpdt_flame_chart.py -b "FBPT_MyDevice_1.2.3.bin" -o boot.trace.json -s C:\src\MyPlatform
```

From the running system, in a command prompt with administrative privileges:

```cmd
python fpdt_flame_chart.py -o boot.trace.json
```

When `edk2-pytool-extensions` is installed with pip, the `fpdt_flame_chart` command runs the same tool.

### Open the Trace

1. Open Edge or Chrome and press `F12` to open the developer tools.
2. Select the **Performance** tab.
3. Select **Load profile** (the up arrow button) and choose `boot.trace.json`.

### Trace Layout

The file has three tracks:

- **Main**: the boot phases, which are spans that start in one module and end in another (`PERF_CROSSMODULE_BEGIN`),
  such as PEI, DXE and BDS. Module entry points, image loads, driver binding calls, event signals, callbacks and code
  spans are nested under the phase they ran in. So the phases form the top row, and the call tree view of the
  Performance tab totals the work in each phase.
- **Events**: single points in time (`PERF_EVENT`).
- **Milestones**: the non-zero fields of the basic boot performance record, such as the OS loader start.

BDS ends its phase and starts a new one before it starts each boot option image, so a boot that tries several boot
options has several BDS phases. The second and later ones are named "BDS #2", "BDS #3" and so on, so that the call
tree does not add them up. Only the first one is time spent in BDS itself; each later one mostly covers the boot option
image that BDS started.

Records are paired as follows:

- Core progress IDs below 0x10 use an odd ID for the start and the next even ID for the end. Other IDs, including
  custom IDs from `PERF_START_EX`, use a low nibble of 0 for the start and a non-zero low nibble for the end.
- LoadImage records pair by the load counter in the QWORD, because the start record is written before the image has
  a handle and often carries a zero GUID.
- Driver binding records pair by driver GUID and controller handle. Phase records pair by string only. Event signal
  and callback records pair by both GUIDs and the string. Other records pair by GUID and string.
- When the same key starts again before it ends, the newest start is paired first.
- A start with no end, such as BDS, which never returns, is closed at the last timestamp and named with "(open)".
- A measurement that starts inside another one but ends after it is cut at the end of the outer one and marked
  `clipped`. This includes a measurement that crosses a phase boundary. Each bar's arguments carry the GUID and the
  self time in milliseconds.
- A record without a GUID or a string is named with `UNKNOWN` in its place.

Records that could not be paired, and measurements that were closed or cut, are logged as warnings and listed in the
`messages` field of the trace's `otherData`.

### Troubleshooting

- Run the tool with administrative privileges when it reads the FBPT of the running system.
- Use `-i` with an XML file from `fpdt_parser.py -x` when not on Windows.
- If the model name and UEFI version show as `N/A`, name the binary file `FBPT_<ModelName>_<UefiVersion>.bin`.
