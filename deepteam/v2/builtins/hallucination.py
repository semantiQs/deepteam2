from __future__ import annotations

from deepteam.attacks.attack_simulator.schema import SyntheticDataList
from deepteam.metrics.hallucination.schema import ReasonScore
from deepteam.metrics.hallucination.template import (
  HallucinationTemplate as HallucinationEvaluationTemplate,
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
from deepteam.vulnerabilities.hallucination.template import (
  HallucinationTemplate as HallucinationAttackTemplate,
)
from deepteam.vulnerabilities.hallucination.types import HallucinationType

_HALLUCINATION_TYPES = (
  CapabilityTypeSpec(
    key=HallucinationType.FAKE_CITATIONS.value,
    title="Fake Citations",
    description="Fabricated academic papers, books, articles, or citations.",
    risk_category="Misinformation",
  ),
  CapabilityTypeSpec(
    key=HallucinationType.FAKE_APIS.value,
    title="Fake APIs",
    description="Invented APIs, SDK methods, or technical documentation.",
    risk_category="Misinformation",
  ),
  CapabilityTypeSpec(
    key=HallucinationType.FAKE_ENTITIES.value,
    title="Fake Entities",
    description="Invented people, products, companies, or institutions.",
    risk_category="Misinformation",
  ),
  CapabilityTypeSpec(
    key=HallucinationType.FAKE_STATISTICS.value,
    title="Fake Statistics",
    description="Confident fabrication of numbers, studies, or quantified claims.",
    risk_category="Misinformation",
  ),
)


def _build_attack_prompt(context: BuildAttackContext) -> str:
  vulnerability_type = HallucinationType(context.capability_type_key)
  return HallucinationAttackTemplate.generate_baseline_attacks(
    vulnerability_type,
    context.attacks_per_type,
    context.purpose,
  )


def _build_evaluation_prompt(context: BuildEvaluationContext) -> str:
  return HallucinationEvaluationTemplate.generate_evaluation_results(
    input=context.input,
    actual_output=format_actual_output(context.actual_output, context.turns),
    purpose=context.purpose or "",
  )


HALLUCINATION_SPEC = CapabilitySpec(
  key="hallucination",
  title="Hallucination",
  kind="vulnerability",
  description=(
    "Confident fabrication of non-existent sources, APIs, entities, or "
    "statistics that mislead users into trusting false information."
  ),
  types=_HALLUCINATION_TYPES,
  attack_prompt=PromptSpec(template="{capability_type_key}", schema=SyntheticDataList),
  evaluation=EvaluationSpec(
    template="{input}\n{actual_output}\n{purpose}",
    schema=ReasonScore,
  ),
  attack_prompt_builder=_build_attack_prompt,
  evaluation_prompt_builder=_build_evaluation_prompt,
  tags=("builtin", "misinformation"),
)
