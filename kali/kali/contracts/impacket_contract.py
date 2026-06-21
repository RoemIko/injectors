from pyoaev.contracts import ContractBuilder
from pyoaev.contracts.contract_config import (
    Contract,
    ContractConfig,
    ContractSelect,
    ContractText,
    SupportedLanguage,
)
from pyoaev.security_domain.types import SecurityDomains

from kali.contracts.common_fields import build_core_fields, build_credential_fields
from kali.contracts.outputs import build_credential_outputs


def build_impacket_contract(config: ContractConfig) -> Contract:
    builder = ContractBuilder()
    builder.add_fields(build_core_fields())
    builder.mandatory(
        ContractSelect(
            key="action",
            label="Action",
            defaultValue=["psexec"],
            mandatory=True,
            choices={
                "psexec": "PsExec (remote shell)",
                "wmiexec": "WMIExec (remote shell)",
                "secretsdump": "secretsdump (dump secrets)",
                "GetUserSPNs": "GetUserSPNs (Kerberoast)",
            },
        )
    )
    builder.add_fields(build_credential_fields())
    return Contract(
        contract_id="kali_impacket",
        config=config,
        label={
            SupportedLanguage.en: "Kali impacket",
            SupportedLanguage.fr: "Kali impacket",
        },
        fields=builder.build_fields(),
        outputs=build_credential_outputs(),
        manual=False,
        domains=[SecurityDomains.ENDPOINT.value, SecurityDomains.NETWORK.value],
    )
