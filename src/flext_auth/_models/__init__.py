# AUTO-GENERATED FILE — Regenerate with: make check
"""Flext Auth. Models package.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from flext_core.lazy import install_lazy_exports

if TYPE_CHECKING:
    from flext_auth._models.auth import FlextAuthModelsAuth
    from flext_auth._models.auth_client_credentials import (
        FlextAuthModelsClientCredentials,
    )
    from flext_auth._models.auth_identity import FlextAuthModelsAuthIdentity
    from flext_auth._models.auth_identity_request import (
        FlextAuthModelsAuthIdentityRequest,
    )
    from flext_auth._models.auth_keycloak import FlextAuthModelsAuthKeycloak
    from flext_auth._models.auth_provider_config import (
        FlextAuthModelsAuthProviderConfig,
    )
    from flext_auth._models.auth_response import FlextAuthModelsAuthResponse
    from flext_auth._models.auth_session import FlextAuthModelsAuthSession
    from flext_auth._models.auth_user_identity_extras import (
        FlextAuthModelsAuthUserIdentityExtras,
    )


_LAZY_IMPORTS: dict[str, str | tuple[str, str]] = {
    "FlextAuthModelsAuth": ".auth",
    "FlextAuthModelsAuthIdentity": ".auth_identity",
    "FlextAuthModelsAuthIdentityRequest": ".auth_identity_request",
    "FlextAuthModelsAuthKeycloak": ".auth_keycloak",
    "FlextAuthModelsAuthProviderConfig": ".auth_provider_config",
    "FlextAuthModelsAuthResponse": ".auth_response",
    "FlextAuthModelsAuthSession": ".auth_session",
    "FlextAuthModelsAuthUserIdentityExtras": ".auth_user_identity_extras",
    "FlextAuthModelsClientCredentials": ".auth_client_credentials",
}
__all__ = (
    "FlextAuthModelsAuth",
    "FlextAuthModelsAuthIdentity",
    "FlextAuthModelsAuthIdentityRequest",
    "FlextAuthModelsAuthKeycloak",
    "FlextAuthModelsAuthProviderConfig",
    "FlextAuthModelsAuthResponse",
    "FlextAuthModelsAuthSession",
    "FlextAuthModelsAuthUserIdentityExtras",
    "FlextAuthModelsClientCredentials",
)

install_lazy_exports(__name__, globals(), _LAZY_IMPORTS)
