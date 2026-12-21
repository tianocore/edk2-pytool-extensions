"""perf package.

This package provides tools for analyzing and reporting firmware performance data.

Modules:
    - fpdt_parser: Parses Firmware Performance Data Table (FPDT) and Firmware Basic Performance Table (FBPT) data.
    - fpdt_flame_chart: Pairs FBPT start and end records and writes them as a trace event file that the Chrome and
      Edge Performance tab draws as a flame chart.
    - perf_report_generator: Generates performance reports in text and HTML formats from FPDT XML data.

Usage:
    Use the fpdt_parser module to extract and parse firmware performance data, the perf_report_generator module
    to create detailed performance reports, and the fpdt_flame_chart module to view the boot as a flame chart.

Copyright (c) Microsoft Corporation
SPDX-License-Identifier: BSD-2-Clause-Patent
"""
