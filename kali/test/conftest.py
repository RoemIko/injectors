"""Mock pyoaev modules before any kali contracts code is imported."""

import sys
from unittest.mock import MagicMock

for mod_path in (
    "pyoaev",
    "pyoaev.configuration",
    "pyoaev.contracts",
    "pyoaev.contracts.contract_config",
    "pyoaev.contracts.contract_output",
    "pyoaev.contracts.contract_utils",
    "pyoaev.security_domain",
    "pyoaev.security_domain.types",
    "pyoaev.helpers",
    "pyoaev.apis",
    "pyoaev.apis.inputs",
    "pyoaev.apis.inputs.search",
    "pyoaev.client",
    "pyoaev.config",
    "injector_common",
    "injector_common.constants",
    "injector_common.targets",
):
    sys.modules[mod_path] = MagicMock()
