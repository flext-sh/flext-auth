# AUTO-GENERATED FILE — Regenerate with: make check
"""Flext Auth.services package.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from flext_core.lazy import install_lazy_exports

if TYPE_CHECKING:
    from flext_auth.services.auth_service import FlextAuthApplicationService
    from flext_auth.services.identity_service import FlextAuthIdentityService
    from flext_auth.services.provider_service import FlextAuthProviderService
    from flext_auth.services.session_service import FlextAuthSessionService


_LAZY_IMPORTS: dict[str, str | tuple[str, str]] = {
    "FlextAuthApplicationService": ".auth_service",
    "FlextAuthIdentityService": ".identity_service",
    "FlextAuthProviderService": ".provider_service",
    "FlextAuthSessionService": ".session_service",
}
__all__ = (
    "FlextAuthApplicationService",
    "FlextAuthIdentityService",
    "FlextAuthProviderService",
    "FlextAuthSessionService",
)

install_lazy_exports(__name__, globals(), _LAZY_IMPORTS)
