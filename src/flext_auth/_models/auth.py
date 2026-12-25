"""Authentication model namespace.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from flext_auth._models import (
    FlextAuthModelsAuthIdentity,
    FlextAuthModelsAuthIdentityRequest,
    FlextAuthModelsAuthProviderConfig,
    FlextAuthModelsAuthResponse,
    FlextAuthModelsAuthSession,
    FlextAuthModelsAuthUserIdentityExtras,
    FlextAuthModelsClientCredentials,
)


class FlextAuthModelsAuth(
    FlextAuthModelsAuthSession,
    FlextAuthModelsAuthIdentityRequest,
    FlextAuthModelsAuthIdentity,
    FlextAuthModelsAuthProviderConfig,
    FlextAuthModelsAuthResponse,
    FlextAuthModelsAuthUserIdentityExtras,
    FlextAuthModelsClientCredentials,
):
    """Authentication model namespace assembled from focused Pydantic owners."""


__all__: list[str] = ["FlextAuthModelsAuth"]
