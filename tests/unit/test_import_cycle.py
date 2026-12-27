"""The public namespaces import cleanly from a fresh interpreter.

``sys.modules`` is global, so an earlier in-process import could hide a cycle
between the model and utility layers. The probe therefore runs in a fresh
interpreter through the project's own process primitive.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import sys

from flext_infra import FlextInfraTestRunner

from tests import tm, u


class TestsFlextAuthImportCycle:
    """Models stay below utilities: no model imports ``u`` at runtime."""

    @staticmethod
    @FlextInfraTestRunner.nodes.mark.slow
    @FlextInfraTestRunner.nodes.mark.parametrize(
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
            ).map(lambda out: out.stdout.strip()),
        )
        tm.that(reported.split(), eq=["FlextAuthUtilities", "FlextAuthModels"])

    @staticmethod
    @FlextInfraTestRunner.nodes.mark.slow
    def test_letters_do_not_load_the_http_library() -> None:
        """A fresh interpreter opens every letter without the HTTP library."""
        code = (
            "import sys\n"
            "from flext_auth import c, m, p, t, u\n"
            "_ = (c.Auth, m.Auth, p.Auth, t.Auth, u.Auth)\n"
            "print('httpx2' in sys.modules)\n"
        )
        loaded = tm.ok(
            u.Cli.run([sys.executable, "-c", code]).map(lambda out: out.stdout.strip())
        )
        tm.that(loaded, eq="False")
