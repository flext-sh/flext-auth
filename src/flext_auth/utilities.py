# AUTO-GENERATED FILE — Regenerate with: make check
"""FlextAuth utilities facade.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from flext_api import FlextApiUtilities

from flext_auth._utilities import (
    FlextAuthUtilitiesAuth,
    FlextAuthUtilitiesAuthScopes,
    FlextAuthUtilitiesManagers,
)


class FlextAuthUtilities(FlextApiUtilities):
    """FlextAuth advanced utilities extending the API utility namespace."""

    class Auth(
        FlextAuthUtilitiesAuth,
        FlextAuthUtilitiesAuthScopes,
        FlextAuthUtilitiesManagers,
    ):
        """Auth-specific utility namespace."""


u = FlextAuthUtilities
__all__: list[str] = ["FlextAuthUtilities", "u"]
