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
from kali.contracts.outputs import build_text_outputs
from kali.library.library_loader import get_library_entries


def build_generic_contract(config: ContractConfig) -> Contract:
    builder = ContractBuilder()
    builder.add_fields(build_core_fields())
    library_choices = {"": "-- none --"}
    for e in get_library_entries():
        library_choices[e.id] = f"[{e.phase}] {e.name}"
    builder.optional(
        ContractSelect(
            key="library_id",
            label="HackTricks attack (library)",
            defaultValue=[""],
            mandatory=False,
            choices=library_choices,
        )
    )
    builder.optional(
        ContractText(key="command", label="Freehand command (overrides library)")
    )
    builder.add_fields(build_credential_fields())
    # Extra placeholders used by library entries (kerbrute/asreproast wordlists,
    # non-default ports, remote-exec commands, reverse-shell callback host/port).
    builder.optional(ContractText(key="wordlist", label="Wordlist path"))
    builder.optional(ContractText(key="port", label="Port"))
    builder.optional(
        ContractText(key="exec_command", label="Command to run on target (remote exec)")
    )
    builder.optional(ContractText(key="lhost", label="Listener host (LHOST)"))
    builder.optional(ContractText(key="lport", label="Listener port (LPORT)"))
    return Contract(
        contract_id="kali_generic",
        config=config,
        label={
            SupportedLanguage.en: "Run Kali command",
            SupportedLanguage.fr: "Run Kali command",
        },
        fields=builder.build_fields(),
        outputs=build_text_outputs(),
        manual=False,
        domains=[SecurityDomains.ENDPOINT.value, SecurityDomains.NETWORK.value],
    )
