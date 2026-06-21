from pyoaev.contracts import ContractBuilder
from pyoaev.contracts.contract_config import (
    Contract,
    ContractConfig,
    ContractSelect,
    ContractText,
    SupportedLanguage,
)
from pyoaev.security_domain.types import SecurityDomains

from kali.contracts.outputs import build_text_outputs


def build_responder_contract(config: ContractConfig) -> Contract:
    builder = ContractBuilder()
    builder.mandatory(ContractText(key="interface", label="Network interface (e.g. eth0)"))
    builder.optional(ContractText(key="duration", label="Duration in seconds (timeout)"))
    builder.optional(
        ContractSelect(
            key="analyze",
            label="Analyze-only (no poisoning)",
            defaultValue=["false"],
            mandatory=False,
            choices={"true": "Yes", "false": "No"},
        )
    )
    return Contract(
        contract_id="kali_responder",
        config=config,
        label={
            SupportedLanguage.en: "Kali responder",
            SupportedLanguage.fr: "Kali responder",
        },
        fields=builder.build_fields(),
        outputs=build_text_outputs(),
        manual=False,
        domains=[SecurityDomains.NETWORK.value],
    )
