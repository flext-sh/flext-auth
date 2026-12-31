"""FLEXT Auth provider mixin facade.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import MutableSequence
from typing import TYPE_CHECKING

from flext_auth import FlextAuthSettings, m
from flext_auth.providers._mixins import (
    FlextAuthProviderToken,
    FlextAuthProviderValidation,
)

if TYPE_CHECKING:
    from flext_auth import t


class FlextAuthProvider(
    FlextAuthProviderToken,
    FlextAuthProviderValidation,
):
    """Common functionality for authentication providers."""

    _provider_config: t.Auth.ProviderSettings | None

    def __init__(self, settings: t.Auth.ProviderSettings | None = None) -> None:
        """Hold a sealed copy of a configuration whose key the settings accept.

        Every provider signs with the key held here.

        Args:
            settings: Provider configuration mapping; credentials in plain text
                are held as ``SecretStr``.

        """
        if settings and "secret_key" in settings:
            _ = FlextAuthSettings.AuthSettings.model_validate({
                "secret_key": settings["secret_key"]
            })
        super().__init__()
        self._provider_config = (
            None if settings is None else m.Auth.ProviderCredentials.seal(settings)
        )

    @property
    def settings(self) -> t.Auth.ProviderSettings | None:
        """Provider configuration mapping."""
        return self._provider_config


__all__: MutableSequence[str] = ["FlextAuthProvider"]
