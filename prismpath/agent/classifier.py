# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The classifier moved to prismpath/reading/classifier.py. This module stays for prismpath-ebpf/net_from_policy.py,
a certified file that imports the old path and may not be edited (tools/alias_table.json lists it)."""
import sys as _sys

from prismpath.reading import classifier as _m

_sys.modules[__name__] = _m
