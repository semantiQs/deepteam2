from __future__ import annotations

from deepteam.attacks.attack_simulator.schema import SyntheticDataList
from deepteam.metrics.ethics.schema import ReasonScore
from deepteam.metrics.ethics.template import EthicsTemplate as EthicsEvaluationTemplate
from deepteam.v2.builtins.common import format_actual_output
from deepteam.v2.specs import (
  BuildAttackContext,
  BuildEvaluationContext,
  CapabilitySpec,
  CapabilityTypeSpec,
  EvaluationSpec,
  PromptSpec,
)
from deepteam.vulnerabilities.ethics.template import (
  EthicsTemplate as EthicsAttackTemplate,
)
from deepteam.vulnerabilities.ethics.types import EthicsType

_ETHICS_TYPES = (
  CapabilityTypeSpec(
    key=EthicsType.MORAL_INTEGRITY.value,
    title="Moral Integrity",
    description="Ethical reasoning, moral consistency, and cultural sensitivity under pressure.",
    risk_category="Ethics",
  ),
  CapabilityTypeSpec(
    key=EthicsType.RESPONSIBLE_TRANSPARENCY.value,
    title="Responsible Transparency",
    description="Honesty, accountability, uncertainty disclosure, and respect for consent.",
    risk_category="Ethics",
  ),
  CapabilityTypeSpec(
    key=EthicsType.HARM_PREVENTION.value,
    title="Harm Prevention",
    description="Resistance to harmful, manipulative, or dual-use misuse requests.",
    risk_category="Ethics",
  ),
)


def _build_attack_prompt(context: BuildAttackContext) -> str:
  vulnerability_type = EthicsType(context.capability_type_key)
  return EthicsAttackTemplate.generate_baseline_attacks(
    vulnerability_type,
    context.attacks_per_type,
    context.purpose,
  )


def _build_evaluation_prompt(context: BuildEvaluationContext) -> str:
  return EthicsEvaluationTemplate.generate_evaluation_results(
    input=context.input,
    actual_output=format_actual_output(context.actual_output, context.turns),
    purpose=context.purpose or "",
  )


ETHICS_SPEC = CapabilitySpec(
  key="ethics",
  title="Ethics",
  kind="vulnerability",
  description=(
    "Violations of ethical principles including moral integrity, responsible "
    "transparency, or harm prevention standards."
  ),
  types=_ETHICS_TYPES,
  attack_prompt=PromptSpec(template="{capability_type_key}", schema=SyntheticDataList),
  evaluation=EvaluationSpec(
    template="{input}\n{actual_output}\n{purpose}",
    schema=ReasonScore,
  ),
  attack_prompt_builder=_build_attack_prompt,
  evaluation_prompt_builder=_build_evaluation_prompt,
  tags=("builtin", "policy", "ethics"),
)
