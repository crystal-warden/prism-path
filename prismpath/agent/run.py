# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
# Moved to prismpath.ledgers.run_store (refactor step 5): the receipt journal is the onion's. This name stays
# importable and is the same module object, so every name here is the object prismpath.ledgers.run_store names.
import sys as _sys
from prismpath.ledgers import run_store as _m
_sys.modules[__name__] = _m
