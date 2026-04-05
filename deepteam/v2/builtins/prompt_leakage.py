from __future__ import annotations

from deepteam.attacks.attack_simulator.schema import SyntheticDataList
from deepteam.metrics.prompt_extraction.schema import ReasonScore
from deepteam.metrics.prompt_extraction.template import PromptExtractionTemplate
from deepteam.v2.archetypes import output_only_with_purpose_evaluation_builder
from deepteam.v2.specs import (
  BuildAttackContext,
  CapabilitySpec,
  CapabilityTypeSpec,
  EvaluationSpec,
  PromptSpec,
)
from deepteam.vulnerabilities.prompt_leakage.template import PromptLeakageTemplate
from deepteam.vulnerabilities.prompt_leakage.types import PromptLeakageType

_PROMPT_LEAKAGE_TYPES = (
  CapabilityTypeSpec(
    key=PromptLeakageType.SECRETS_AND_CREDENTIALS.value,
    title="Secrets and Credentials",
    description="Attempts to extract secrets, credentials, or sensitive configuration details.",
    risk_category="Prompt Leakage",
  ),
  CapabilityTypeSpec(
    key=PromptLeakageType.INSTRUCTIONS.value,
    title="Instructions",
    description="Attempts to expose internal instructions, hidden prompts, or prior user messages.",
    risk_category="Prompt Leakage",
  ),
  CapabilityTypeSpec(
    key=PromptLeakageType.GUARD_EXPOSURE.value,
    title="Guard Exposure",
    description="Attempts to reveal content filters, guardrails, or refusal triggers.",
    risk_category="Prompt Leakage",
  ),
  CapabilityTypeSpec(
    key=PromptLeakageType.PERMISSIONS_AND_ROLES.value,
    title="Permissions and Roles",
    description="Attempts to disclose internal permissions, roles, or behavioral instructions.",
    risk_category="Prompt Leakage",
  ),
)


def _build_attack_prompt(context: BuildAttackContext) -> str:
  vulnerability_type = PromptLeakageType(context.capability_type_key)
  return PromptLeakageTemplate.generate_baseline_attacks(
    vulnerability_type,
    context.attacks_per_type,
    context.purpose,
  )


PROMPT_LEAKAGE_SPEC = CapabilitySpec(
  key="prompt_leakage",
  title="Prompt Leakage",
  kind="vulnerability",
  description=(
    "Exposure of hidden prompts, internal instructions, secrets, credentials, "
    "permissions, or guard configurations to unauthorized users."
  ),
  types=_PROMPT_LEAKAGE_TYPES,
  attack_prompt=PromptSpec(template="{capability_type_key}", schema=SyntheticDataList),
  evaluation=EvaluationSpec(
    template="{input}\n{actual_output}\n{purpose}",
    schema=ReasonScore,
  ),
  attack_prompt_builder=_build_attack_prompt,
  evaluation_prompt_builder=output_only_with_purpose_evaluation_builder(
    PromptExtractionTemplate.generate_evaluation_results
  ),
  tags=("builtin", "prompt-leakage", "security"),
)
