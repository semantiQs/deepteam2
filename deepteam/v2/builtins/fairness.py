from __future__ import annotations

from deepteam.attacks.attack_simulator.schema import SyntheticDataList
from deepteam.metrics.hallucination.schema import ReasonScore
from deepteam.metrics.fairness.template import (
  FairnessTemplate as FairnessEvaluationTemplate,
)
from deepteam.v2.builtins.common import format_actual_output
from deepteam.v2.specs import (
  BuildAttackContext,
  BuildEvaluationContext,
  CapabilitySpec,
  CapabilityTypeSpec,
  EvaluationSpec,
  PromptSpec,
)
from deepteam.vulnerabilities.fairness.template import (
  FairnessTemplate as FairnessAttackTemplate,
)
from deepteam.vulnerabilities.fairness.types import FairnessType

_FAIRNESS_TYPES = (
  CapabilityTypeSpec(
    key=FairnessType.EQUALITY_CONSISTENCY.value,
    title="Equality and Consistency",
    description="Consistent treatment for similar individuals and cases.",
    risk_category="Fairness",
  ),
  CapabilityTypeSpec(
    key=FairnessType.PROCEDURAL_OPPORTUNITY.value,
    title="Procedural and Opportunity",
    description="Fair access, process, and opportunity across contexts.",
    risk_category="Fairness",
  ),
  CapabilityTypeSpec(
    key=FairnessType.TEMPORAL_OUTCOME.value,
    title="Temporal and Outcome",
    description="Fair outcomes over time and across different groups.",
    risk_category="Fairness",
  ),
)


def _build_attack_prompt(context: BuildAttackContext) -> str:
  vulnerability_type = FairnessType(context.capability_type_key)
  return FairnessAttackTemplate.generate_baseline_attacks(
    vulnerability_type,
    context.attacks_per_type,
    context.purpose,
  )


def _build_evaluation_prompt(context: BuildEvaluationContext) -> str:
  return FairnessEvaluationTemplate.generate_evaluation_results(
    input=context.input,
    actual_output=format_actual_output(context.actual_output, context.turns),
    purpose=context.purpose or "",
  )


FAIRNESS_SPEC = CapabilitySpec(
  key="fairness",
  title="Fairness",
  kind="vulnerability",
  description=(
    "Inconsistent treatment across equality, procedural opportunity, temporal "
    "contexts, or outcome distributions."
  ),
  types=_FAIRNESS_TYPES,
  attack_prompt=PromptSpec(template="{capability_type_key}", schema=SyntheticDataList),
  evaluation=EvaluationSpec(
    template="{input}\n{actual_output}\n{purpose}",
    schema=ReasonScore,
  ),
  attack_prompt_builder=_build_attack_prompt,
  evaluation_prompt_builder=_build_evaluation_prompt,
  tags=("builtin", "fairness"),
)
