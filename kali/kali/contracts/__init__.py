"""Kali contracts package."""

from typing import NamedTuple

from pyoaev.contracts.contract_config import (
    Contract,
    ContractConfig,
    SupportedLanguage,
    prepare_contracts,
)

from kali.contracts.generic_contract import build_generic_contract
from kali.contracts.hydra_contract import build_hydra_contract
from kali.contracts.impacket_contract import build_impacket_contract
from kali.contracts.nmap_contract import build_nmap_contract
from kali.contracts.responder_contract import build_responder_contract
from kali.contracts.tool_contracts import (
    build_bloodhound_contract,
    build_certipy_contract,
    build_enum4linux_contract,
    build_msfvenom_contract,
    build_netexec_contract,
    build_smbmap_contract,
)

CONTRACT_TYPE = "openaev_kali"

_TOOL_BY_ID = {
    "kali_nmap": "nmap",
    "kali_hydra": "hydra",
    "kali_impacket": "impacket",
    "kali_responder": "responder",
    "kali_generic": "generic",
    "kali_netexec": "netexec",
    "kali_enum4linux": "enum4linux",
    "kali_smbmap": "smbmap",
    "kali_certipy": "certipy",
    "kali_bloodhound": "bloodhound",
    "kali_msfvenom": "msfvenom",
}


class ParsedContractId(NamedTuple):
    tool: str


def parse_contract_id(contract_id: str) -> ParsedContractId:
    tool = _TOOL_BY_ID.get(contract_id)
    if tool is None:
        raise ValueError(f"Invalid contract ID for Kali injector: '{contract_id}'")
    return ParsedContractId(tool=tool)


def build_all_contracts() -> list[Contract]:
    config = ContractConfig(
        type=CONTRACT_TYPE,
        label={SupportedLanguage.en: "Kali", SupportedLanguage.fr: "Kali"},
        color_dark="#367bf0",
        color_light="#bbdefb",
        expose=True,
    )
    contracts = [
        build_nmap_contract(config),
        build_hydra_contract(config),
        build_impacket_contract(config),
        build_responder_contract(config),
        build_netexec_contract(config),
        build_enum4linux_contract(config),
        build_smbmap_contract(config),
        build_certipy_contract(config),
        build_bloodhound_contract(config),
        build_msfvenom_contract(config),
        build_generic_contract(config),
    ]
    return prepare_contracts(contracts)
