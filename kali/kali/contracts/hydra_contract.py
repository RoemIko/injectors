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
from kali.contracts.outputs import build_credential_outputs


def build_hydra_contract(config: ContractConfig) -> Contract:
    builder = ContractBuilder()
    builder.add_fields(build_core_fields())
    builder.mandatory(
        ContractSelect(
            key="service",
            label="Service",
            defaultValue=["ssh"],
            mandatory=True,
            choices={
                "ssh": "SSH",
                "rdp": "RDP",
                "smb": "SMB",
                "ftp": "FTP",
                "http-get": "HTTP GET",
            },
        )
    )
    builder.optional(ContractText(key="username", label="Username"))
    builder.optional(ContractText(key="password", label="Password (single)"))
    builder.optional(ContractText(key="wordlist", label="Password wordlist path"))
    builder.optional(ContractText(key="extra_args", label="Extra hydra args"))
    return Contract(
        contract_id="kali_hydra",
        config=config,
        label={SupportedLanguage.en: "Kali hydra", SupportedLanguage.fr: "Kali hydra"},
        fields=builder.build_fields(),
        outputs=build_credential_outputs(),
        manual=False,
        domains=[SecurityDomains.NETWORK.value, SecurityDomains.ENDPOINT.value],
    )
