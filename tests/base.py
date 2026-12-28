"""Service base for flext-auth tests.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from typing import override

from flext_tests import FlextTestsServiceBase

from tests import TestsFlextAuthSettings, m, p


class TestsFlextAuthServiceBase(FlextTestsServiceBase):
    """Auth test service base with source and test settings namespaces."""

    @classmethod
    @override
    def runtime_bootstrap_options(cls) -> p.RuntimeBootstrapOptions:
        return m.RuntimeBootstrapOptions(settings_type=TestsFlextAuthSettings)


s = TestsFlextAuthServiceBase

__all__: list[str] = ["TestsFlextAuthServiceBase", "s"]
