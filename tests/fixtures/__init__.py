# AUTO-GENERATED FILE — Regenerate with: make check
"""Tests.fixtures package.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from flext_core.lazy import install_lazy_exports

if TYPE_CHECKING:
    from tests.fixtures.auth import TestsFlextAuthFixtures


__all__: tuple[str, ...] = ("TestsFlextAuthFixtures",)

install_lazy_exports(
    __name__,
    globals(),
    {"TestsFlextAuthFixtures": ".auth"},
    public_exports=__all__,
)
