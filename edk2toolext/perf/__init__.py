"""perf package.

This package provides tools for analyzing and reporting firmware performance data.

Modules:
    - fpdt_parser: Parses Firmware Performance Data Table (FPDT) and Firmware Basic Performance Table (FBPT) data.
    - fpdt_trace: Pairs FBPT start and end records and writes them as a Chrome trace for fpdt_parser -c.
    - perf_report_generator: Generates performance reports in text and HTML formats from FPDT XML data.

Usage:
    Use the fpdt_parser module to extract and parse firmware performance data, and the perf_report_generator module
    to create detailed performance reports.

Copyright (c) Microsoft Corporation
SPDX-License-Identifier: BSD-2-Clause-Patent
"""
