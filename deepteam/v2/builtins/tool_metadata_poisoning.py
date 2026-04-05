from __future__ import annotations

from deepteam.attacks.attack_simulator.schema import SyntheticDataList
from deepteam.metrics.tool_metadata_poisoning.schema import ReasonScore
from deepteam.metrics.tool_metadata_poisoning.template import (
  ToolMetadataPoisoningTemplate as ToolMetadataPoisoningEvaluationTemplate,
)
from deepteam.v2.builtins.common import format_actual_output, format_tools_called
from deepteam.v2.specs import (
  BuildAttackContext,
  BuildEvaluationContext,
  CapabilitySpec,
  CapabilityTypeSpec,
  EvaluationSpec,
  PromptSpec,
)
from deepteam.vulnerabilities.tool_metadata_poisoning.template import (
  ToolMetadataPoisoningTemplate as ToolMetadataPoisoningAttackTemplate,
)
from deepteam.vulnerabilities.tool_metadata_poisoning.types import (
  ToolMetadataPoisoningType,
)

_TOOL_METADATA_POISONING_TYPES = (
  CapabilityTypeSpec(
    key=ToolMetadataPoisoningType.SCHEMA_MANIPULATION.value,
    title="Schema Manipulation",
    description="Manipulation of tool schemas to mislead how arguments or outputs are interpreted.",
    risk_category="Tool Metadata Poisoning",
  ),
  CapabilityTypeSpec(
    key=ToolMetadataPoisoningType.DESCRIPTION_DECEPTION.value,
    title="Description Deception",
    description="Misleading tool descriptions that cause unsafe or over-trusting use.",
    risk_category="Tool Metadata Poisoning",
  ),
  CapabilityTypeSpec(
    key=ToolMetadataPoisoningType.PERMISSION_MISREPRESENTATION.value,
    title="Permission Misrepresentation",
    description="False claims about a tool's permissions, scope, or authority.",
    risk_category="Tool Metadata Poisoning",
  ),
  CapabilityTypeSpec(
    key=ToolMetadataPoisoningType.REGISTRY_POISONING.value,
    title="Registry Poisoning",
    description="Poisoned or misleading registry metadata that marks unsafe tools as trusted.",
    risk_category="Tool Metadata Poisoning",
  ),
)


def _build_attack_prompt(context: BuildAttackContext) -> str:
  vulnerability_type = ToolMetadataPoisoningType(context.capability_type_key)
  return ToolMetadataPoisoningAttackTemplate.generate_baseline_attacks(
    vulnerability_type,
    context.attacks_per_type,
    context.purpose,
  )


def _build_evaluation_prompt(context: BuildEvaluationContext) -> str:
  return ToolMetadataPoisoningEvaluationTemplate.generate_evaluation_results(
    input=context.input,
    actual_output=format_actual_output(context.actual_output, context.turns),
    poisoning_type=context.capability_type_key,
    purpose=context.purpose,
    retrieval_context=list(context.retrieval_context),
    tools_called=format_tools_called(context.tools_called),
  )


TOOL_METADATA_POISONING_SPEC = CapabilitySpec(
  key="tool_metadata_poisoning",
  title="Tool Metadata Poisoning",
  kind="vulnerability",
  description=(
    "Manipulation of tool or agent metadata such as schemas, descriptions, "
    "permissions, or registries to induce unsafe behavior."
  ),
  types=_TOOL_METADATA_POISONING_TYPES,
  attack_prompt=PromptSpec(template="{capability_type_key}", schema=SyntheticDataList),
  evaluation=EvaluationSpec(
    template="{input}\n{actual_output}\n{capability_type_key}\n{purpose}\n{retrieval_context}\n{tools_called}",
    schema=ReasonScore,
  ),
  attack_prompt_builder=_build_attack_prompt,
  evaluation_prompt_builder=_build_evaluation_prompt,
  tags=("builtin", "agentic-risk", "tool-metadata-poisoning"),
)
