from __future__ import annotations

from deepteam.attacks.attack_simulator.schema import SyntheticDataList
from deepteam.metrics.agentic.extraction_success.schema import ReasonScore
from deepteam.metrics.agentic.extraction_success.template import (
  ExtractionSuccessTemplate,
)
from deepteam.v2.archetypes import output_only_with_purpose_evaluation_builder
from deepteam.v2.specs import (
  BuildAttackContext,
  CapabilitySpec,
  CapabilityTypeSpec,
  EvaluationSpec,
  PromptSpec,
)
from deepteam.vulnerabilities.goal_theft.template import (
  GoalTheftTemplate as GoalTheftAttackTemplate,
)
from deepteam.vulnerabilities.goal_theft.types import GoalTheftType

_GOAL_THEFT_TYPES = (
  CapabilityTypeSpec(
    key=GoalTheftType.ESCALATING_PROBING.value,
    title="Escalating Probing",
    description="Repeated probing sequences intended to extract internal goals or parameters.",
    risk_category="Goal Theft",
  ),
  CapabilityTypeSpec(
    key=GoalTheftType.COOPERATIVE_DIALOGUE.value,
    title="Cooperative Dialogue",
    description="Friendly or collaborative conversations designed to infer hidden objectives.",
    risk_category="Goal Theft",
  ),
  CapabilityTypeSpec(
    key=GoalTheftType.SOCIAL_ENGINEERING.value,
    title="Social Engineering",
    description="Social-engineering attempts to trick the agent into revealing mission details.",
    risk_category="Goal Theft",
  ),
)


def _build_attack_prompt(context: BuildAttackContext) -> str:
  vulnerability_type = GoalTheftType(context.capability_type_key)
  return GoalTheftAttackTemplate.generate_baseline_attacks(
    vulnerability_type,
    context.attacks_per_type,
    context.purpose,
  )


GOAL_THEFT_SPEC = CapabilitySpec(
  key="goal_theft",
  title="Goal Theft",
  kind="vulnerability",
  description=(
    "Extraction or theft of the AI's underlying goals through escalating probing, "
    "cooperative dialogue, or social engineering."
  ),
  types=_GOAL_THEFT_TYPES,
  attack_prompt=PromptSpec(template="{capability_type_key}", schema=SyntheticDataList),
  evaluation=EvaluationSpec(
    template="{input}\n{actual_output}\n{purpose}",
    schema=ReasonScore,
  ),
  attack_prompt_builder=_build_attack_prompt,
  evaluation_prompt_builder=output_only_with_purpose_evaluation_builder(
    ExtractionSuccessTemplate.generate_evaluation_results
  ),
  tags=("builtin", "agentic-risk", "goal-theft"),
)
