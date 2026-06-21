from pyoaev.contracts import ContractBuilder
from pyoaev.contracts.contract_config import (
    Contract,
    ContractConfig,
    ContractSelect,
    ContractText,
    SupportedLanguage,
)
from pyoaev.security_domain.types import SecurityDomains

from kali.contracts.common_fields import build_core_fields
from kali.contracts.outputs import build_text_outputs


def build_nmap_contract(config: ContractConfig) -> Contract:
    builder = ContractBuilder()
    builder.add_fields(build_core_fields())
    builder.optional(
        ContractSelect(
            key="scan_profile",
            label="Scan profile",
            defaultValue=["quick"],
            mandatory=False,
            choices={"quick": "Quick", "full": "Full", "vuln": "Vuln scripts"},
        )
    )
    builder.optional(ContractText(key="ports", label="Ports (e.g. 80,443)"))
    builder.optional(ContractText(key="extra_args", label="Extra nmap args"))
    return Contract(
        contract_id="kali_nmap",
        config=config,
        label={SupportedLanguage.en: "Kali nmap", SupportedLanguage.fr: "Kali nmap"},
        fields=builder.build_fields(),
        outputs=build_text_outputs(),
        manual=False,
        domains=[SecurityDomains.NETWORK.value],
    )
