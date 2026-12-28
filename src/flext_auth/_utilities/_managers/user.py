"""Auth user manager namespace.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import MutableMapping
from datetime import UTC, datetime
from typing import TYPE_CHECKING, ClassVar

from flext_api import u

from flext_auth._utilities._managers import FlextAuthUserManagerCreate

if TYPE_CHECKING:
    from flext_auth import FlextAuthSettings, p, t


class FlextAuthUserManager(FlextAuthUserManagerCreate):
    """User management business logic."""

    config: FlextAuthSettings
    logger: p.Logger
    _users: MutableMapping[str, t.Auth.ManagersUserData]
    _DATETIME_ADAPTER: ClassVar[u.type_adapter[datetime]] = u.type_adapter(datetime)
    _MIN_DATETIME: ClassVar[datetime] = datetime.min.replace(tzinfo=UTC)

    def __init__(self) -> None:
        """Initialize user manager with configuration."""
        super().__init__()
        self.logger = u.fetch_logger(__name__)
        self._users = {}


class FlextAuthUserManagers:
    """Operation that composes the user manager."""

    @staticmethod
    def user_manager() -> p.Auth.IdentityManager:
        """Compose an empty user manager.

        Returns:
            A new manager; each composition owns its own store.

        """
        return FlextAuthUserManager()


__all__: list[str] = ["FlextAuthUserManagers"]
