# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
# Moved to prismpath.ledgers.evidence (refactor step 5): the episode evidence writer is the onion's. This name stays
# importable and is the same module object, so every name here is the object prismpath.ledgers.evidence names.
import sys as _sys
from prismpath.ledgers import evidence as _m
_sys.modules[__name__] = _m
