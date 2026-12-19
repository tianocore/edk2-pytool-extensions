# Firmware Performance Data Table (FPDT) Parser Tool

## Overview of UEFI Performance Tables

Analyzing UEFI performance is critical for understanding and optimizing the boot process of a system. The Firmware
Performance Data Table (FPDT) and Firmware Basic Performance Table (FBPT) are the primary ACPI tables used by UEFI
firmware to store performance metrics related to the boot process. The `fpdt_parser.py` tool is designed to parse the
FPDT and FBPT data from a Windows system. It extracts performance records, such as boot times and event timestamps, and
outputs the results in human-readable formats like text or XML.

For more information about the FPDT and FBPT, refer to the ACPI Specification:

- [ACPI 6.5 Specification](https://uefi.org/specs/ACPI/6.5_A)
- [ACI 6.5 Specification - FPDT Section](https://uefi.org/specs/ACPI/6.5_A/05_ACPI_Software_Programming_Model.html#firmware-performance-data-table-fpdt)
- [ACPI 6.5 Specification - FBPT Section](https://uefi.org/specs/ACPI/6.5_A/05_ACPI_Software_Programming_Model.html#firmware-basic-boot-performance-table)

## How to Use

### Prerequisites

- Ensure you have Python installed on your system.
- The tool is designed to run on Windows systems.
- Administrative privileges may be required to access firmware tables.

### Command-Line Arguments

The `fpdt_parser.py` tool accepts the following arguments:

- `-t` or `--output_text`: Specifies the name of the output text file to store the parsed FPDT information.
- `-x` or `--output_xml`: Specifies the name of the output XML file to store the parsed FPDT information.
- `-c` or `--output_chrome_trace`: Specifies the name of the output Chrome trace event file (JSON), for example
  `boot.trace.json`. See [Chrome Trace File](#chrome-trace-file).
- `-s` or `--src_tree_root`: One or more roots of UEFI code trees. The tool scans their DEC, INF and FDF files for
  GUIDs and uses the names it finds in the Chrome trace. Without it, modules are named by GUID.
- `-b` or `--input_bin`: Specifies the name of the input binary file containing the FBPT data. If not provided, the
  tool will attempt to retrieve the data directly from the system firmware. Name the file
  `FBPT_<ModelName>_<UefiVersion>.bin`, for example `FBPT_MyDevice_1.2.3.bin`. The model name and UEFI version in the
  output are taken from the file name. The UEFI version may contain only digits and dots. Any other name gives `N/A`
  for both.

### Steps to Run

1. Open a command prompt with administrative privileges.
2. Navigate to the directory containing `fpdt_parser.py`.
3. Execute the script with the desired arguments. For example, this will dump the data to an XML file:

   ```cmd
   python fpdt_parser.py  -x output.xml
   ```

   This will write the boot as a trace for the Chrome or Edge Performance tab (see
   [Chrome Trace File](#chrome-trace-file)):

   ```cmd
   python fpdt_parser.py -c boot.trace.json
   ```

4. View the Results:

   - The tool will generate the specified output files containing the parsed FPDT and FBPT data.
   - If no binary file was provided, the tool will log the retrieved data and save it in the specified formats.

### Example Output

- **Text File**:
  The text file will contain detailed information about the UEFI version, model, and performance records.

- **XML File**:
  The XML file will store the same information in a structured format, suitable for further processing or analysis.
  In particular, the XML file can be directly provided as input to the `perf_report_generator.py` tool for generating
  a performance report.

- **Chrome Trace File**: See below.

### Chrome Trace File

The FBPT is a trace: each measurement is a start record and an end record. With `-c`, the tool pairs each start record
with its end record and writes the pairs in the
[Chrome trace event format](https://docs.google.com/document/d/1CvAClvFfyA5R-PhYUmn5OOQtYMH4h6I0nSsKchNAySU). Open the
file in the Performance tab of the Chrome or Edge developer tools ("Load profile"), or in `chrome://tracing`. Each
measurement is drawn as a bar at the time it ran, and a measurement that ran inside another one is drawn below it, so
the boot reads as a flame chart.

#### Generate the Trace

Read the FBPT of the running system (administrative command prompt) and write the trace:

```cmd
python fpdt_parser.py -c boot.trace.json
```

Read a saved FBPT binary instead, and name the modules from one or more UEFI source trees:

```cmd
python fpdt_parser.py -b "FBPT_MyDevice_1.2.3.bin" -c boot.trace.json -s C:\src\MyPlatform C:\src\MU_BASECORE
```

When `edk2-pytool-extensions` is installed with pip, the `fpdt_parser` command runs the same tool, and `-c` can be
combined with `-x` and `-t` to write all outputs in one run:

```cmd
fpdt_parser -b "FBPT_MyDevice_1.2.3.bin" -x boot.xml -c boot.trace.json -s C:\src\MyPlatform
```

#### Open the Trace

1. Open Edge or Chrome and press `F12` to open the developer tools.
2. Select the **Performance** tab.
3. Select **Load profile** (the up arrow button) and choose `boot.trace.json`.

The file can also be loaded in `edge://tracing` or `chrome://tracing`.

#### Trace Layout

The file has four tracks:

- **Phases**: spans that start in one module and end in another (`PERF_CROSSMODULE_BEGIN`), such as PEI, DXE and BDS.
- **Main**: module entry points, image loads, driver binding calls, event signals, callbacks and code spans.
- **Events**: single points in time (`PERF_EVENT`).
- **Milestones**: the non-zero fields of the basic boot performance record, such as the OS loader start.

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
  `clipped`. Each bar's arguments carry the GUID and the self time in milliseconds.

### Troubleshooting

- Run the tool with administrative privileges if accessing the performance data directly from the operating system.
- If using an input FBPT binary, ensure the input binary file exists and is correctly named.
