"""Authentication password model helpers.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import bcrypt

from flext_auth import c


class FlextAuthModelsAuthCredential:
    """Credential model namespace owning the bcrypt password hashing."""

    class PasswordUtil:
        """Password utilities for authentication."""

        @staticmethod
        def hash_password(password: str, *, rounds: int | None = None) -> str:
            """Hash a password using bcrypt.

            Args:
                password: Plain credential to hash.
                rounds: Explicit domain policy, or the existing default when omitted.

            Returns:
                Salted bcrypt hash of the credential.

            """
            salt = bcrypt.gensalt(
                rounds=c.Auth.DEFAULT_HASH_ROUNDS if rounds is None else rounds,
            )
            return bcrypt.hashpw(password.encode(), salt).decode()

        @staticmethod
        def verify_password(password: str, hashed: str) -> bool:
            """Verify a password against its hash.

            Args:
                password: Plain credential to check.
                hashed: Stored bcrypt hash to compare against.

            Returns:
                Whether the credential matches the stored hash.

            """
            return bcrypt.checkpw(password.encode(), hashed.encode())


__all__: list[str] = ["FlextAuthModelsAuthCredential"]
