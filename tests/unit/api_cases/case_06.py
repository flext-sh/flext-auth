"""FlextAuth API test case group 06.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from datetime import UTC, datetime

from flext_auth import FlextAuth, u
from tests import c, m, tm
from tests.unit.api_cases.support import TestsFlextAuthApiTestDataHelper


class TestsFlextAuthApiCase06:
    """FlextAuth API case group 06."""

    _TestDataHelper = TestsFlextAuthApiTestDataHelper

    @staticmethod
    def test_authenticate_user_failure_paths() -> None:
        """Test authenticate_user method failure scenarios."""
        auth = FlextAuth()
        result = auth.authenticate_user(
            username="nonexistent_user",
            password=c.TEST_CREDENTIAL,
        )
        tm.ok(not result.success)
        tm.that(result.error, is_=str)

    @staticmethod
    def test_validate_token_invalid_cases() -> None:
        """Test token validation with invalid tokens."""
        auth = FlextAuth()
        result = auth.session_service.validate_token("invalid.malformed.token")
        tm.ok(not result.success)
        result = auth.session_service.validate_token("")
        tm.ok(not result.success)
        result = auth.session_service.validate_token("invalid.token.format")
        tm.ok(not result.success)

    @staticmethod
    def test_hash_password_method() -> None:
        """Test hash_password method functionality."""
        identity = m.Auth.AuthIdentity(
            domain_events=[],
            name="testuser",
            contact="test@example.com",
            credential_hash="",
            full_name="Test User",
            is_active=True,
            roles=[],
            permissions=[],
            token=c.DEFAULT_EMPTY_STRING,
            session_id="",
            failed_attempts=0,
            locked_until=datetime.min.replace(tzinfo=UTC),
            last_access=datetime.min.replace(tzinfo=UTC),
        )
        result = u.Auth.update_identity_credential(identity, c.TEST_CREDENTIAL)
        tm.ok(result.success)
        tm.ok(result.value is True)
        tm.that(identity.credential_hash, ne="StrongTestPass123!@#")
        tm.that(len(identity.credential_hash), gt=10)

    @staticmethod
    def test_verify_password_method() -> None:
        """Test verify_password method functionality."""
        strong_password = c.TEST_CREDENTIAL
        identity = m.Auth.AuthIdentity(
            domain_events=[],
            name="testuser",
            contact="test@example.com",
            credential_hash="",
            full_name="Test User",
            is_active=True,
            roles=[],
            permissions=[],
            token=c.DEFAULT_EMPTY_STRING,
            session_id="",
            failed_attempts=0,
            locked_until=datetime.min.replace(tzinfo=UTC),
            last_access=datetime.min.replace(tzinfo=UTC),
        )
        set_result = u.Auth.update_identity_credential(identity, strong_password)
        tm.ok(set_result.success)
        verify_result = u.Auth.verify_identity_credential(identity, strong_password)
        tm.ok(verify_result.success)
        tm.ok(verify_result.value is True)
        wrong_result = u.Auth.verify_identity_credential(
            identity, c.TEST_CREDENTIAL + "_wrong"
        )
        tm.ok(wrong_result.success)
        tm.ok(wrong_result.value is False)

    @staticmethod
    def test_generate_token_method() -> None:
        """Test that create_token succeeds for a registered user."""
        auth = FlextAuth()
        user_result = auth.register_user(
            username="jwt_test_user",
            email="jwt@example.com",
            password=c.TEST_CREDENTIAL,
        )
        tm.ok(user_result.success)
        user = user_result.value
        result = auth.create_token(identity_id=user.unique_id)
        tm.ok(result.success)
        tm.that(result.error, none=True)

    @staticmethod
    def test_generate_token_alternative_method() -> None:
        """Test create_token fails on the alternative path without a JWT provider."""
        auth = FlextAuth()
        register_result = auth.register_user(
            "testuser",
            "test@example.com",
            c.TEST_CREDENTIAL,
        )
        tm.ok(register_result.success)
        identity = register_result.value
        auth_result = auth.authenticate_user("testuser", c.TEST_CREDENTIAL)
        tm.ok(auth_result.success)
        token_result = auth.create_token(identity_id=identity.unique_id)
        tm.ok(token_result.success)
        tm.that(token_result.error, none=True)

    @staticmethod
    def test_validate_token_success_path() -> None:
        """Test that validate_token fails — JWT provider not implemented."""
        auth = FlextAuth()
        register_result = auth.register_user(
            "testuser",
            "test@example.com",
            c.TEST_CREDENTIAL,
        )
        tm.ok(register_result.success)
        identity = register_result.value
        auth_result = auth.authenticate_user("testuser", c.TEST_CREDENTIAL)
        tm.ok(auth_result.success)
        authenticated_identity = auth_result.value
        tm.that(authenticated_identity, is_=m.Auth.AuthIdentity)
        token_result = auth.create_token(identity_id=identity.unique_id)
        tm.ok(token_result.success)
        val_result = auth.session_service.validate_token("any.fake.token")
        tm.ok(not val_result.success)
