"""ContractOutputElement builders per tool."""

from pyoaev.contracts import ContractBuilder
from pyoaev.contracts.contract_config import ContractOutputElement, ContractOutputType


def _text() -> ContractOutputElement:
    return ContractOutputElement(
        type=ContractOutputType.Text,
        field="text",
        isMultiple=True,
        isFindingCompatible=True,
        labels=["kali"],
    )


def _credentials() -> ContractOutputElement:
    return ContractOutputElement(
        type=ContractOutputType.Credentials,
        field="credentials",
        isMultiple=True,
        isFindingCompatible=True,
        labels=["kali"],
    )


def build_text_outputs() -> list:
    return ContractBuilder().add_outputs([_text()]).build_outputs()


def build_credential_outputs() -> list:
    return ContractBuilder().add_outputs([_text(), _credentials()]).build_outputs()
