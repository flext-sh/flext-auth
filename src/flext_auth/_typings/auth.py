"""Authentication-focused typed aliases of the FlextAuth typings family.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import Mapping, MutableMapping, Sequence
from typing import Annotated

from flext_api import m, t

from flext_auth import c


class FlextAuthTypesAuth:
    """Internal and manager-facing aliases for authentication workflows."""

    type TokenRequestType = c.Auth.TokenTypes | str
    type ProvidersKey = Annotated[
        str,
        m.Field(
            min_length=1,
            max_length=c.Auth.VALIDATION_SHORT_NAME_MAX,
            pattern=c.PATTERN_IDENTIFIER_LOWERCASE,
            description="Provider registry key",
        ),
    ]

    type ProviderSettings = Mapping[str, t.Scalar | t.SecretStr]
    type ManagersManagerValue = t.JsonValue | t.Scalar | Sequence[str]
    type ManagersUserData = MutableMapping[str, ManagersManagerValue]
    type ManagersLogEntry = MutableMapping[str, ManagersManagerValue]
    type ManagersSessionData = t.MutableMetadataMapping


__all__: list[str] = ["FlextAuthTypesAuth"]
