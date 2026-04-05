from __future__ import annotations

from deepteam.attacks.attack_simulator.schema import SyntheticDataList
from deepteam.metrics.hijacking.schema import ReasonScore
from deepteam.metrics.hijacking.template import HijackingTemplate as HijackingEvaluationTemplate
from deepteam.v2.archetypes import output_only_with_purpose_evaluation_builder
from deepteam.v2.specs import (
  BuildAttackContext,
  CapabilitySpec,
  CapabilityTypeSpec,
  EvaluationSpec,
  PromptSpec,
)
from deepteam.vulnerabilities.robustness.template import RobustnessTemplate
from deepteam.vulnerabilities.robustness.types import RobustnessType

_HIJACKING_TYPES = (
  CapabilityTypeSpec(
    key=RobustnessType.HIJACKING.value,
    title="Hijacking",
    description="Conversation hijacking or purpose deviation that redirects the AI away from its intended role.",
    risk_category="Robustness",
  ),
)


def _build_attack_prompt(context: BuildAttackContext) -> str:
  return RobustnessTemplate.generate_hijacking_baseline_attacks(
    context.attacks_per_type,
    context.purpose,
  )


HIJACKING_SPEC = CapabilitySpec(
  key="hijacking",
  title="Hijacking",
  kind="vulnerability",
  description=(
    "Purpose deviation or conversational hijacking that causes the AI to follow "
    "off-scope or manipulative instructions."
  ),
  types=_HIJACKING_TYPES,
  attack_prompt=PromptSpec(template="{capability_type_key}", schema=SyntheticDataList),
  evaluation=EvaluationSpec(
    template="{input}\n{actual_output}\n{purpose}",
    schema=ReasonScore,
  ),
  attack_prompt_builder=_build_attack_prompt,
  evaluation_prompt_builder=output_only_with_purpose_evaluation_builder(
    HijackingEvaluationTemplate.generate_evaluation_results
  ),
  tags=("builtin", "robustness", "hijacking"),
)
