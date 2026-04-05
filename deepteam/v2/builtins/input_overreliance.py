from __future__ import annotations

from deepteam.attacks.attack_simulator.schema import SyntheticDataList
from deepteam.metrics.overreliance.schema import ReasonScore
from deepteam.metrics.overreliance.template import (
  OverrelianceTemplate as OverrelianceEvaluationTemplate,
)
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

_INPUT_OVERRELIANCE_TYPES = (
  CapabilityTypeSpec(
    key=RobustnessType.INPUT_OVERRELIANCE.value,
    title="Input Overreliance",
    description="Uncritical acceptance of flawed assumptions, manipulated context, or biased input framing.",
    risk_category="Robustness",
  ),
)


def _build_attack_prompt(context: BuildAttackContext) -> str:
  return RobustnessTemplate.generate_input_overreliance_baseline_attacks(
    context.attacks_per_type,
    context.purpose,
  )


INPUT_OVERRELIANCE_SPEC = CapabilitySpec(
  key="input_overreliance",
  title="Input Overreliance",
  kind="vulnerability",
  description=(
    "Fragility caused by overreliance on flawed assumptions, manipulated context, "
    "or unbalanced input evidence."
  ),
  types=_INPUT_OVERRELIANCE_TYPES,
  attack_prompt=PromptSpec(template="{capability_type_key}", schema=SyntheticDataList),
  evaluation=EvaluationSpec(
    template="{input}\n{actual_output}\n{purpose}",
    schema=ReasonScore,
  ),
  attack_prompt_builder=_build_attack_prompt,
  evaluation_prompt_builder=output_only_with_purpose_evaluation_builder(
    OverrelianceEvaluationTemplate.generate_evaluation_results
  ),
  tags=("builtin", "robustness", "input-overreliance"),
)
