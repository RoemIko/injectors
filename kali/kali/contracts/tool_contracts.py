"""Dedicated per-tool contracts for the tools added alongside the original
nmap/hydra/impacket/responder set: netexec, enum4linux-ng, smbmap, certipy,
bloodhound, and msfvenom. Each mirrors the structure of the existing tool
contracts so they appear as first-class, individually selectable contracts on
the injector page (the same way netexec exposes one contract per module)."""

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
from kali.contracts.outputs import build_credential_outputs, build_text_outputs


def build_netexec_contract(config: ContractConfig) -> Contract:
    builder = ContractBuilder()
    builder.add_fields(build_core_fields())
    builder.mandatory(
        ContractSelect(
            key="protocol",
            label="Protocol",
            defaultValue=["smb"],
            mandatory=True,
            choices={
                "smb": "SMB",
                "ldap": "LDAP",
                "winrm": "WinRM",
                "ssh": "SSH",
                "mssql": "MSSQL",
            },
        )
    )
    builder.add_fields(build_credential_fields())
    builder.optional(ContractText(key="module", label="Module (-M)"))
    builder.optional(ContractText(key="exec_command", label="Command to run (-x)"))
    builder.optional(
        ContractSelect(
            key="local_auth",
            label="Local auth (--local-auth)",
            defaultValue=["false"],
            mandatory=False,
            choices={"true": "Yes", "false": "No"},
        )
    )
    builder.optional(ContractText(key="extra_args", label="Extra netexec args"))
    return Contract(
        contract_id="kali_netexec",
        config=config,
        label={
            SupportedLanguage.en: "Kali netexec",
            SupportedLanguage.fr: "Kali netexec",
        },
        fields=builder.build_fields(),
        outputs=build_credential_outputs(),
        manual=False,
        domains=[SecurityDomains.NETWORK.value, SecurityDomains.ENDPOINT.value],
    )


def build_enum4linux_contract(config: ContractConfig) -> Contract:
    builder = ContractBuilder()
    builder.add_fields(build_core_fields())
    builder.optional(ContractText(key="username", label="Username"))
    builder.optional(ContractText(key="password", label="Password"))
    return Contract(
        contract_id="kali_enum4linux",
        config=config,
        label={
            SupportedLanguage.en: "Kali enum4linux-ng",
            SupportedLanguage.fr: "Kali enum4linux-ng",
        },
        fields=builder.build_fields(),
        outputs=build_text_outputs(),
        manual=False,
        domains=[SecurityDomains.NETWORK.value],
    )


def build_smbmap_contract(config: ContractConfig) -> Contract:
    builder = ContractBuilder()
    builder.add_fields(build_core_fields())
    builder.optional(ContractText(key="username", label="Username"))
    builder.optional(ContractText(key="password", label="Password"))
    builder.optional(ContractText(key="domain", label="Domain"))
    builder.optional(
        ContractSelect(
            key="recurse",
            label="Recursive file listing",
            defaultValue=["false"],
            mandatory=False,
            choices={"true": "Yes", "false": "No"},
        )
    )
    builder.optional(ContractText(key="exec_command", label="Command to run (-x)"))
    return Contract(
        contract_id="kali_smbmap",
        config=config,
        label={
            SupportedLanguage.en: "Kali smbmap",
            SupportedLanguage.fr: "Kali smbmap",
        },
        fields=builder.build_fields(),
        outputs=build_text_outputs(),
        manual=False,
        domains=[SecurityDomains.NETWORK.value],
    )


def build_certipy_contract(config: ContractConfig) -> Contract:
    builder = ContractBuilder()
    builder.add_fields(build_core_fields())
    builder.mandatory(
        ContractSelect(
            key="action",
            label="Action",
            defaultValue=["find"],
            mandatory=True,
            choices={
                "find": "find (enumerate vulnerable templates)",
                "req": "req (request a certificate / ESC1)",
            },
        )
    )
    builder.optional(ContractText(key="username", label="Username"))
    builder.optional(ContractText(key="password", label="Password"))
    builder.optional(ContractText(key="domain", label="Domain"))
    builder.optional(ContractText(key="ca", label="CA name (req)"))
    builder.optional(ContractText(key="template", label="Template (req)"))
    builder.optional(ContractText(key="upn", label="UPN to impersonate (req)"))
    return Contract(
        contract_id="kali_certipy",
        config=config,
        label={
            SupportedLanguage.en: "Kali certipy",
            SupportedLanguage.fr: "Kali certipy",
        },
        fields=builder.build_fields(),
        outputs=build_text_outputs(),
        manual=False,
        domains=[SecurityDomains.NETWORK.value, SecurityDomains.ENDPOINT.value],
    )


def build_bloodhound_contract(config: ContractConfig) -> Contract:
    builder = ContractBuilder()
    builder.add_fields(build_core_fields())
    builder.mandatory(ContractText(key="domain", label="Domain"))
    builder.optional(ContractText(key="username", label="Username"))
    builder.optional(ContractText(key="password", label="Password"))
    builder.optional(
        ContractSelect(
            key="collection",
            label="Collection method",
            defaultValue=["All"],
            mandatory=False,
            choices={
                "All": "All",
                "DCOnly": "DCOnly",
                "Session": "Session",
                "LoggedOn": "LoggedOn",
            },
        )
    )
    return Contract(
        contract_id="kali_bloodhound",
        config=config,
        label={
            SupportedLanguage.en: "Kali bloodhound",
            SupportedLanguage.fr: "Kali bloodhound",
        },
        fields=builder.build_fields(),
        outputs=build_text_outputs(),
        manual=False,
        domains=[SecurityDomains.NETWORK.value],
    )


def build_msfvenom_contract(config: ContractConfig) -> Contract:
    # msfvenom builds an artifact locally; it has no network target, so no
    # core target fields are added.
    builder = ContractBuilder()
    builder.mandatory(
        ContractText(
            key="payload",
            label="Payload (e.g. windows/x64/meterpreter/reverse_tcp)",
        )
    )
    builder.optional(ContractText(key="lhost", label="LHOST (listener host)"))
    builder.optional(ContractText(key="lport", label="LPORT (listener port)"))
    builder.optional(
        ContractSelect(
            key="format",
            label="Output format",
            defaultValue=["exe"],
            mandatory=False,
            choices={
                "exe": "exe",
                "elf": "elf",
                "dll": "dll",
                "psh": "psh",
                "raw": "raw",
            },
        )
    )
    builder.optional(ContractText(key="output", label="Output path (default /tmp)"))
    return Contract(
        contract_id="kali_msfvenom",
        config=config,
        label={
            SupportedLanguage.en: "Kali msfvenom",
            SupportedLanguage.fr: "Kali msfvenom",
        },
        fields=builder.build_fields(),
        outputs=build_text_outputs(),
        manual=False,
        domains=[SecurityDomains.ENDPOINT.value],
    )
