"""FlextAuth typings base — foundational aliases owner of the private family.

Copyright (c) 2026 FLEXT Team. All rights reserved.
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING

from flext_api import t

if TYPE_CHECKING:
    from flext_auth import FlextAuthTokenSigning


class FlextAuthTypesBase:
    """Base and foundational owner of the FlextAuth private typings family.

    Holds the core scalar aliases every composed ``FlextAuthTypes*`` owner
    inherits, so the family MRO is explicit and the domain namespace composes
    all owners through multiple inheritance.
    """

    type DateTimeValue = datetime
    type TokensClaimMap = t.MutableJsonMapping
    type SigningKeySource = FlextAuthTokenSigning.nodes.PyJWKClient


__all__: list[str] = ["FlextAuthTypesBase"]
