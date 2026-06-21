"""Shared contract fields (target selectors, credentials)."""

from pyoaev.contracts.contract_config import (
    ContractAsset,
    ContractAssetGroup,
    ContractElement,
    ContractExpectations,
    ContractSelect,
    ContractText,
    Expectation,
    ExpectationType,
)
from pyoaev.contracts.contract_utils import ContractCardinality

from injector_common.constants import (
    TARGET_PROPERTY_SELECTOR_KEY,
    TARGET_SELECTOR_KEY,
    TARGETS_KEY,
)
from injector_common.targets import TargetProperty, target_property_choices_dict


def build_core_fields() -> list[ContractElement]:
    target_selector = ContractSelect(
        key=TARGET_SELECTOR_KEY,
        label="Type of targets",
        defaultValue=["asset-groups"],
        mandatory=True,
        choices={
            "assets": "Assets",
            "manual": "Manual",
            "asset-groups": "Asset groups",
        },
    )
    targets_assets = ContractAsset(
        cardinality=ContractCardinality.Multiple,
        label="Targeted assets",
        mandatory=False,
        mandatoryConditionFields=[target_selector.key],
        mandatoryConditionValues={target_selector.key: "assets"},
        visibleConditionFields=[target_selector.key],
        visibleConditionValues={target_selector.key: "assets"},
    )
    target_asset_groups = ContractAssetGroup(
        cardinality=ContractCardinality.Multiple,
        label="Targeted asset groups",
        mandatory=False,
        mandatoryConditionFields=[target_selector.key],
        mandatoryConditionValues={target_selector.key: "asset-groups"},
        visibleConditionFields=[target_selector.key],
        visibleConditionValues={target_selector.key: "asset-groups"},
    )
    target_property_selector = ContractSelect(
        key=TARGET_PROPERTY_SELECTOR_KEY,
        label="Targeted assets property",
        defaultValue=[TargetProperty.AUTOMATIC.name.lower()],
        mandatory=False,
        choices=target_property_choices_dict,
        mandatoryConditionFields=[target_selector.key],
        mandatoryConditionValues={target_selector.key: ["assets", "asset-groups"]},
        visibleConditionFields=[target_selector.key],
        visibleConditionValues={target_selector.key: ["assets", "asset-groups"]},
    )
    targets_manual = ContractText(
        key=TARGETS_KEY,
        label="Manual targets (comma-separated)",
        mandatory=False,
        mandatoryConditionFields=[target_selector.key],
        mandatoryConditionValues={target_selector.key: "manual"},
        visibleConditionFields=[target_selector.key],
        visibleConditionValues={target_selector.key: "manual"},
    )
    expectations = ContractExpectations(
        key="expectations",
        label="Expectations",
        mandatory=False,
        cardinality=ContractCardinality.Multiple,
        predefinedExpectations=[
            Expectation(
                expectation_type=ExpectationType.vulnerability,
                expectation_name="Not vulnerable",
                expectation_description="",
                expectation_score=100,
                expectation_expectation_group=False,
            )
        ],
    )
    return [
        target_selector,
        targets_assets,
        target_asset_groups,
        target_property_selector,
        targets_manual,
        expectations,
    ]


def build_credential_fields() -> list[ContractElement]:
    return [
        ContractText(key="username", label="Username", mandatory=False),
        ContractText(key="password", label="Password", mandatory=False),
        ContractText(key="hash", label="NTLM hash", mandatory=False),
        ContractText(key="domain", label="Domain", mandatory=False),
    ]
