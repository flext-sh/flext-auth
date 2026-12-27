# AUTO-GENERATED FILE — Regenerate with: make check
"""Tests.unit package.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from flext_core.lazy import install_lazy_exports

if TYPE_CHECKING:
    from tests.unit.test_client_credentials import TestsFlextAuthClientCredentials
    from tests.unit.test_credential_display import TestsFlextAuthCredentialDisplay
    from tests.unit.test_oauth2_provider import TestsFlextAuthOAuth2Provider
    from tests.unit.test_registry_composition import TestsFlextAuthRegistryComposition


_LAZY_IMPORTS: dict[str, str | tuple[str, str]] = {
    "TestsFlextAuthClientCredentials": ".test_client_credentials",
    "TestsFlextAuthCredentialDisplay": ".test_credential_display",
    "TestsFlextAuthOAuth2Provider": ".test_oauth2_provider",
    "TestsFlextAuthRegistryComposition": ".test_registry_composition",
}
__all__ = (
    "TestsFlextAuthClientCredentials",
    "TestsFlextAuthCredentialDisplay",
    "TestsFlextAuthOAuth2Provider",
    "TestsFlextAuthRegistryComposition",
)

install_lazy_exports(__name__, globals(), _LAZY_IMPORTS)
