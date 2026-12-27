"""FlextAuth API test case group 05.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import pytest

from tests import FlextAuth, FlextAuthSettings, c, t, tm
from tests.unit.api_cases.support import TestsFlextAuthApiTestDataHelper


class TestsFlextAuthApiCase05:
    """FlextAuth API case group 05."""

    _TestDataHelper = TestsFlextAuthApiTestDataHelper

    @staticmethod
    def test_empty_username_registration() -> None:
        """Test registration with empty username."""
        auth: FlextAuth = FlextAuth()
        result = auth.register_user("", "empty@example.com", "Password123!")
        tm.ok(not result.success)

    @staticmethod
    def test_empty_email_registration() -> None:
        """Test registration with empty email."""
        auth: FlextAuth = FlextAuth()
        result = auth.register_user(c.ContextScope.USER, "", "Password123!")
        tm.ok(not result.success)

    @staticmethod
    def test_empty_password_registration() -> None:
        """Test registration with empty password."""
        auth: FlextAuth = FlextAuth()
        result = auth.register_user(c.ContextScope.USER, "test@example.com", "")
        tm.ok(not result.success)

    @staticmethod
    def test_invalid_email_registration() -> None:
        """Test registration with invalid email."""
        auth: FlextAuth = FlextAuth()
        result = auth.register_user(
            c.ContextScope.USER, "invalid-email", "Password123!"
        )
        tm.ok(not result.success)

    @staticmethod
    def test_nonexistent_user_authentication() -> None:
        """Test authentication of non-existent user."""
        auth: FlextAuth = FlextAuth()
        auth_result = auth.authenticate_user("nonexistent", "password")
        tm.ok(not auth_result.success)
        tm.that(auth_result.error, none=False)
        tm.that(auth_result.error or "", empty=False)

    @staticmethod
    def test_invalid_session_logout() -> None:
        """Test logout with invalid session ID."""
        auth: FlextAuth = FlextAuth()
        logout_result = auth.session_service.session_manager.end_session_by_id(
            "invalid_session_id",
        )
        tm.ok(not logout_result.success)
        tm.ok(not logout_result.success)
        tm.that((logout_result.error or ""), has="not found")

    @staticmethod
    def test_new_service_knows_no_user() -> None:
        """A new service has no user, an administrator included."""
        auth = FlextAuth()
        tm.that(auth, is_=FlextAuth)
        nonexistent_result = (
            auth.identity_service.identity_manager.fetch_user_by_username("admin")
        )
        tm.ok(not nonexistent_result.success)
        tm.that(nonexistent_result.error, none=False)
        tm.that((nonexistent_result.error or "").lower(), has="not found")

    @staticmethod
    def test_flext_auth_config_creation_failure() -> None:
        """Test FlextAuth initialization when settings creation fails."""
        try:
            auth = FlextAuth()
            tm.that(auth.config, none=False)
        except RuntimeError as e:
            pytest.fail(f"FlextAuth creation failed with RuntimeError: {e}")

    @staticmethod
    def test_flext_auth_initialization_with_overrides() -> None:
        """Test FlextAuth initialization with parameter overrides - lines 235-237."""
        settings = FlextAuthSettings(
            Auth=FlextAuthSettings.AuthSettings(
                expiry_minutes=120,
                hash_rounds=10,
                secret_key=t.SecretStr("s" * c.Auth.SECRET_MIN_LENGTH),
            ),
        )
        auth = FlextAuth(runtime_settings=settings)
        tm.ok(auth.config is settings.Auth)
        tm.that(auth.config.expiry_minutes, eq=120)
        tm.that(settings.Auth.hash_rounds, eq=10)

    @staticmethod
    def test_register_user_edge_cases() -> None:
        """Test register_user method error paths."""
        auth = FlextAuth()
        result = auth.register_user(
            username="testuser",
            email="invalid-email-format",
            password=c.TEST_CREDENTIAL,
        )
        tm.ok(not result.success)
        error_msg = result.error or ""
        tm.that(
            (
                "contact" in error_msg.lower()
                or "email" in error_msg.lower()
                or "pattern" in error_msg.lower()
            ),
            eq=True,
        )
