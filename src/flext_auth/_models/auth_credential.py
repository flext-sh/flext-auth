"""Authentication password model helpers.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from flext_auth import u


class FlextAuthModelsAuthCredential:
    """Credential model namespace for password hashing helpers."""

    class PasswordUtil:
        """Password utilities for authentication."""

        @staticmethod
        def hash_password(password: str) -> str:
            """Hash a password using bcrypt.

            Args:
                password: Plain credential to hash.

            Returns:
                Salted bcrypt hash of the credential.

            """
            return u.Auth.hash_password(password)

        @staticmethod
        def verify_password(password: str, hashed: str) -> bool:
            """Verify a password against its hash.

            Args:
                password: Plain credential to check.
                hashed: Stored bcrypt hash to compare against.

            Returns:
                Whether the credential matches the stored hash.

            """
            return u.Auth.verify_password(password, hashed)


__all__: list[str] = ["FlextAuthModelsAuthCredential"]
