# AUTO-GENERATED FILE — Regenerate with: make check
"""Flext Auth. Constants package.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from flext_core.lazy import install_lazy_exports

if TYPE_CHECKING:
    from flext_auth._constants.auth import FlextAuthConstantsAuth
    from flext_auth._constants.auth_claims import FlextAuthConstantsAuthClaims
    from flext_auth._constants.auth_enums import FlextAuthConstantsAuthEnums
    from flext_auth._constants.auth_security import FlextAuthConstantsAuthSecurity
    from flext_auth._constants.auth_values import FlextAuthConstantsAuthValues
    from flext_auth._constants.base import FlextAuthConstantsBase


_LAZY_IMPORTS: dict[str, str | tuple[str, str]] = {
    "FlextAuthConstantsAuth": ".auth",
    "FlextAuthConstantsAuthClaims": ".auth_claims",
    "FlextAuthConstantsAuthEnums": ".auth_enums",
    "FlextAuthConstantsAuthSecurity": ".auth_security",
    "FlextAuthConstantsAuthValues": ".auth_values",
    "FlextAuthConstantsBase": ".base",
}
__all__ = (
    "FlextAuthConstantsAuth",
    "FlextAuthConstantsAuthClaims",
    "FlextAuthConstantsAuthEnums",
    "FlextAuthConstantsAuthSecurity",
    "FlextAuthConstantsAuthValues",
    "FlextAuthConstantsBase",
)

install_lazy_exports(__name__, globals(), _LAZY_IMPORTS)
