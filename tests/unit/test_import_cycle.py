"""The public namespaces import cleanly from a fresh interpreter.

``sys.modules`` is global, so an earlier in-process import could hide a cycle
between the model and utility layers. The probe therefore runs in a fresh
interpreter through the project's own process primitive.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import sys

from flext_cli import settings

from tests import c, m, tm, u


class TestsFlextAuthImportCycle:
    """Models stay below utilities: no model imports ``u`` at runtime."""

    @staticmethod
    @c.Tests.MARK.slow
    @c.Tests.MARK.parametrize(
        "code",
        [
            "from flext_auth import u, m\nprint(u.__name__, m.__name__)\n",
            "from flext_auth import m, u\nprint(u.__name__, m.__name__)\n",
        ],
    )
    def test_utilities_and_models_import_in_a_fresh_interpreter(code: str) -> None:
        """Both import orders expose the same public namespaces in a fresh process."""
        reported = tm.ok(
            u.Cli.run(
                [sys.executable, "-c", code],
                m.Cli.RunRequest(timeout=int(settings.cli_process_heartbeat_seconds)),
            ).map(lambda out: out.stdout.strip()),
        )
        tm.that(reported.split(), eq=["FlextAuthUtilities", "FlextAuthModels"])
