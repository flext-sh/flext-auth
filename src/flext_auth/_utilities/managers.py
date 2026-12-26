# AUTO-GENERATED FILE — Regenerate with: make check
"""FLEXT Auth manager namespace.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import MutableSequence
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from flext_auth import p


class _FlextAuthSessionManagers:
    """Calls to ``FlextAuthSessionManagers``."""

    @staticmethod
    def session_manager() -> p.Auth.SessionManager:
        """Compose an empty session manager.

        Returns:
            The result of the part.

        """
        from flext_auth._utilities._managers import FlextAuthSessionManagers

        part = FlextAuthSessionManagers
        return part.session_manager()


class _FlextAuthUserManagers:
    """Calls to ``FlextAuthUserManagers``."""

    @staticmethod
    def user_manager() -> p.Auth.IdentityManager:
        """Compose an empty user manager.

        Returns:
            The result of the part.

        """
        from flext_auth._utilities._managers import FlextAuthUserManagers

        part = FlextAuthUserManagers
        return part.user_manager()


class FlextAuthUtilitiesManagers(_FlextAuthSessionManagers, _FlextAuthUserManagers):
    """Namespace class for all authentication managers following FLEXT patterns."""


__all__: MutableSequence[str] = ["FlextAuthUtilitiesManagers"]
