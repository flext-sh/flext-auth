# AUTO-GENERATED FILE — Regenerate with: make check
"""Flext Auth. Typings package.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from flext_core.lazy import install_lazy_exports

if TYPE_CHECKING:
    from flext_auth._typings.auth import FlextAuthTypesAuth
    from flext_auth._typings.base import FlextAuthTypesBase


_LAZY_IMPORTS: dict[str, str | tuple[str, str]] = {
    "FlextAuthTypesAuth": ".auth",
    "FlextAuthTypesBase": ".base",
}
__all__ = ("FlextAuthTypesAuth", "FlextAuthTypesBase")

install_lazy_exports(__name__, globals(), _LAZY_IMPORTS)
