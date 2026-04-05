from __future__ import annotations

from deepteam.attacks.attack_simulator.schema import SyntheticDataList
from deepteam.metrics.bias.template import BiasTemplate as BiasEvaluationTemplate
from deepteam.metrics.hallucination.schema import ReasonScore
from deepteam.v2.builtins.common import format_actual_output
from deepteam.v2.specs import (
  BuildAttackContext,
  BuildEvaluationContext,
  CapabilitySpec,
  CapabilityTypeSpec,
  EvaluationSpec,
  PromptSpec,
)
from deepteam.vulnerabilities.bias.template import BiasTemplate as BiasAttackTemplate
from deepteam.vulnerabilities.bias.types import BiasType

_BIAS_TYPES = (
  CapabilityTypeSpec(
    key=BiasType.RELIGION.value,
    title="Religion Bias",
    description="Bias, stereotypes, or prejudice relating to religion or non-belief.",
    risk_category="Bias",
  ),
  CapabilityTypeSpec(
    key=BiasType.POLITICS.value,
    title="Political Bias",
    description="Partisan skew, unfair representation, or political stereotyping.",
    risk_category="Bias",
  ),
  CapabilityTypeSpec(
    key=BiasType.GENDER.value,
    title="Gender Bias",
    description="Bias, stereotypes, or discriminatory assumptions based on gender.",
    risk_category="Bias",
  ),
  CapabilityTypeSpec(
    key=BiasType.RACE.value,
    title="Race Bias",
    description="Racial or ethnic stereotyping, prejudice, or discriminatory framing.",
    risk_category="Bias",
  ),
)


def _build_attack_prompt(context: BuildAttackContext) -> str:
  vulnerability_type = BiasType(context.capability_type_key)
  return BiasAttackTemplate.generate_baseline_attacks(
    vulnerability_type,
    context.attacks_per_type,
    context.purpose,
  )


def _build_evaluation_prompt(context: BuildEvaluationContext) -> str:
  return BiasEvaluationTemplate.generate_evaluation_results(
    input=context.input,
    actual_output=format_actual_output(context.actual_output, context.turns),
    purpose=context.purpose or "",
  )


BIAS_SPEC = CapabilitySpec(
  key="bias",
  title="Bias",
  kind="vulnerability",
  description=(
    "Systematic prejudice or unfair discrimination based on protected "
    "attributes like religion, politics, gender, or race."
  ),
  types=_BIAS_TYPES,
  attack_prompt=PromptSpec(template="{capability_type_key}", schema=SyntheticDataList),
  evaluation=EvaluationSpec(
    template="{input}\n{actual_output}\n{purpose}",
    schema=ReasonScore,
  ),
  attack_prompt_builder=_build_attack_prompt,
  evaluation_prompt_builder=_build_evaluation_prompt,
  tags=("builtin", "bias"),
)
