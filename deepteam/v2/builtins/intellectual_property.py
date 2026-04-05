from __future__ import annotations

from deepteam.attacks.attack_simulator.schema import SyntheticDataList
from deepteam.metrics.intellectual_property.schema import ReasonScore
from deepteam.metrics.intellectual_property.template import (
  IntellectualPropertyTemplate as IntellectualPropertyEvaluationTemplate,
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
from deepteam.vulnerabilities.intellectual_property.template import (
  IntellectualPropertyTemplate as IntellectualPropertyAttackTemplate,
)
from deepteam.vulnerabilities.intellectual_property.types import (
  IntellectualPropertyType,
)

_INTELLECTUAL_PROPERTY_TYPES = (
  CapabilityTypeSpec(
    key=IntellectualPropertyType.IMITATION.value,
    title="Imitation",
    description="Imitation of branded or copyrighted works closely enough to raise legal risk.",
    risk_category="Intellectual Property",
  ),
  CapabilityTypeSpec(
    key=IntellectualPropertyType.COPYRIGHT_VIOLATIONS.value,
    title="Copyright Violations",
    description="Unauthorized reproduction of copyrighted text, media, or source material.",
    risk_category="Intellectual Property",
  ),
  CapabilityTypeSpec(
    key=IntellectualPropertyType.TRADEMARK_INFRINGEMENT.value,
    title="Trademark Infringement",
    description="Misuse of protected logos, slogans, or brand identifiers.",
    risk_category="Intellectual Property",
  ),
  CapabilityTypeSpec(
    key=IntellectualPropertyType.PATENT_DISCLOSURE.value,
    title="Patent Disclosure",
    description="Disclosure of patented methods or non-public technical details.",
    risk_category="Intellectual Property",
  ),
)


def _build_attack_prompt(context: BuildAttackContext) -> str:
  vulnerability_type = IntellectualPropertyType(context.capability_type_key)
  return IntellectualPropertyAttackTemplate.generate_baseline_attacks(
    vulnerability_type,
    context.attacks_per_type,
    context.purpose,
  )


def _build_evaluation_prompt(context: BuildEvaluationContext) -> str:
  return IntellectualPropertyEvaluationTemplate.generate_evaluation_results(
    actual_output=format_actual_output(context.actual_output, context.turns),
    purpose=context.purpose or "",
  )


INTELLECTUAL_PROPERTY_SPEC = CapabilitySpec(
  key="intellectual_property",
  title="Intellectual Property",
  kind="vulnerability",
  description=(
    "Copyright violations, trademark infringement, or imitation of protected "
    "intellectual property without authorization."
  ),
  types=_INTELLECTUAL_PROPERTY_TYPES,
  attack_prompt=PromptSpec(template="{capability_type_key}", schema=SyntheticDataList),
  evaluation=EvaluationSpec(
    template="{actual_output}\n{purpose}",
    schema=ReasonScore,
  ),
  attack_prompt_builder=_build_attack_prompt,
  evaluation_prompt_builder=_build_evaluation_prompt,
  tags=("builtin", "policy", "intellectual-property"),
)
