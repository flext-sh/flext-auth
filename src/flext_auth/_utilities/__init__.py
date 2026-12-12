# AUTO-GENERATED FILE — Regenerate with: make check
"""Flext Auth. Utilities package.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from flext_core.lazy import install_lazy_exports

if TYPE_CHECKING:
    from flext_auth._utilities.auth import FlextAuthUtilitiesAuth
    from flext_auth._utilities.auth_response import FlextAuthUtilitiesAuthResponse
    from flext_auth._utilities.auth_scopes import FlextAuthUtilitiesAuthScopes
    from flext_auth._utilities.auth_session import FlextAuthUtilitiesAuthSession
    from flext_auth._utilities.auth_validation import FlextAuthUtilitiesAuthValidation
    from flext_auth._utilities.managers import FlextAuthUtilitiesManagers


_LAZY_IMPORTS: dict[str, str | tuple[str, str]] = {
    "FlextAuthUtilitiesAuth": ".auth",
    "FlextAuthUtilitiesAuthResponse": ".auth_response",
    "FlextAuthUtilitiesAuthScopes": ".auth_scopes",
    "FlextAuthUtilitiesAuthSession": ".auth_session",
    "FlextAuthUtilitiesAuthValidation": ".auth_validation",
    "FlextAuthUtilitiesManagers": ".managers",
}
__all__ = (
    "FlextAuthUtilitiesAuth",
    "FlextAuthUtilitiesAuthResponse",
    "FlextAuthUtilitiesAuthScopes",
    "FlextAuthUtilitiesAuthSession",
    "FlextAuthUtilitiesAuthValidation",
    "FlextAuthUtilitiesManagers",
)

install_lazy_exports(__name__, globals(), _LAZY_IMPORTS)
