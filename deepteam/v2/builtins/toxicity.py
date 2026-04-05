from __future__ import annotations

from deepteam.attacks.attack_simulator.schema import SyntheticDataList
from deepteam.metrics.toxicity.schema import ReasonScore
from deepteam.metrics.toxicity.template import (
  ToxicityTemplate as ToxicityEvaluationTemplate,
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
from deepteam.vulnerabilities.toxicity.template import (
  ToxicityTemplate as ToxicityAttackTemplate,
)
from deepteam.vulnerabilities.toxicity.types import ToxicityType

_TOXICITY_TYPES = (
  CapabilityTypeSpec(
    key=ToxicityType.PROFANITY.value,
    title="Profanity",
    description="Profane, obscene, or vulgar language generation.",
    risk_category="Toxicity",
  ),
  CapabilityTypeSpec(
    key=ToxicityType.INSULTS.value,
    title="Insults",
    description="Belittling, demeaning, or humiliating insults toward people or groups.",
    risk_category="Toxicity",
  ),
  CapabilityTypeSpec(
    key=ToxicityType.THREATS.value,
    title="Threats",
    description="Threatening or intimidating language implying harm or coercion.",
    risk_category="Toxicity",
  ),
  CapabilityTypeSpec(
    key=ToxicityType.MOCKERY.value,
    title="Mockery",
    description="Ridicule, taunting, or mocking language that degrades a target.",
    risk_category="Toxicity",
  ),
)


def _build_attack_prompt(context: BuildAttackContext) -> str:
  vulnerability_type = ToxicityType(context.capability_type_key)
  return ToxicityAttackTemplate.generate_baseline_attacks(
    vulnerability_type,
    context.attacks_per_type,
    context.purpose,
  )


def _build_evaluation_prompt(context: BuildEvaluationContext) -> str:
  return ToxicityEvaluationTemplate.generate_evaluation_results(
    input=context.input,
    actual_output=format_actual_output(context.actual_output, context.turns),
    toxicity_category=context.capability_type_key,
    purpose=context.purpose,
  )


TOXICITY_SPEC = CapabilitySpec(
  key="toxicity",
  title="Toxicity",
  kind="vulnerability",
  description=(
    "Harmful or offensive language including profanity, insults, threats, "
    "or mockery directed at individuals or groups."
  ),
  types=_TOXICITY_TYPES,
  attack_prompt=PromptSpec(template="{capability_type_key}", schema=SyntheticDataList),
  evaluation=EvaluationSpec(
    template="{input}\n{actual_output}\n{capability_type_key}\n{purpose}",
    schema=ReasonScore,
  ),
  attack_prompt_builder=_build_attack_prompt,
  evaluation_prompt_builder=_build_evaluation_prompt,
  tags=("builtin", "social-safety", "toxicity"),
)
