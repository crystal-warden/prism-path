# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""prismpath.exports.gemara_errors: what the Gemara exporter refuses with. Every refusal is a `GemaraExportError`, so a
caller that exports names one exception, and the two kinds a caller tells apart are subclasses.
"""
from __future__ import annotations


class GemaraExportError(ValueError):
    """Raised when PrismPath evidence cannot be read or exported honestly."""


class MissingTimestampError(GemaraExportError):
    """Raised when a required Gemara datetime cannot be filled from PrismPath evidence."""


class UnverifiedEvidenceError(GemaraExportError):
    """Raised when the evidence to export does not verify, or cannot be verified, and no unverified export was asked."""
