# AUTO-GENERATED FILE — Regenerate with: make check
"""Flext Auth.providers. Mixins package.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from flext_core.lazy import install_lazy_exports

if TYPE_CHECKING:
    from flext_auth.providers._mixins.codec import FlextAuthProviderCodec
    from flext_auth.providers._mixins.tokens import FlextAuthProviderToken
    from flext_auth.providers._mixins.validation import FlextAuthProviderValidation


_LAZY_IMPORTS: dict[str, str | tuple[str, str]] = {
    "FlextAuthProviderCodec": ".codec",
    "FlextAuthProviderToken": ".tokens",
    "FlextAuthProviderValidation": ".validation",
}
__all__ = (
    "FlextAuthProviderCodec",
    "FlextAuthProviderToken",
    "FlextAuthProviderValidation",
)

install_lazy_exports(__name__, globals(), _LAZY_IMPORTS)
