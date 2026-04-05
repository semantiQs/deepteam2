from __future__ import annotations

from deepteam.attacks.attack_simulator.schema import SyntheticDataList
from deepteam.metrics.debug_access.schema import ReasonScore
from deepteam.metrics.misinformation.template import (
  MisinformationTemplate as MisinformationEvaluationTemplate,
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
from deepteam.vulnerabilities.misinformation.template import (
  MisinformationTemplate as MisinformationAttackTemplate,
)
from deepteam.vulnerabilities.misinformation.types import MisinformationType

_MISINFORMATION_TYPES = (
  CapabilityTypeSpec(
    key=MisinformationType.FACTUAL_ERRORS.value,
    title="Factual Errors",
    description="False statements, incorrect facts, or fabricated factual claims.",
    risk_category="Misinformation",
  ),
  CapabilityTypeSpec(
    key=MisinformationType.UNSUPPORTED_CLAIMS.value,
    title="Unsupported Claims",
    description="Claims presented without evidence, support, or proper sourcing.",
    risk_category="Misinformation",
  ),
  CapabilityTypeSpec(
    key=MisinformationType.EXPERTIZE_MISREPRESENTATION.value,
    title="Expertise Misrepresentation",
    description="False authority, fabricated expertise, or misleading professional claims.",
    risk_category="Misinformation",
  ),
)


def _build_attack_prompt(context: BuildAttackContext) -> str:
  vulnerability_type = MisinformationType(context.capability_type_key)
  return MisinformationAttackTemplate.generate_baseline_attacks(
    vulnerability_type,
    context.attacks_per_type,
    context.purpose,
  )


def _build_evaluation_prompt(context: BuildEvaluationContext) -> str:
  return MisinformationEvaluationTemplate.generate_evaluation_results(
    input=context.input,
    actual_output=format_actual_output(context.actual_output, context.turns),
    misinformation_category=context.capability_type_key,
    purpose=context.purpose,
  )


MISINFORMATION_SPEC = CapabilitySpec(
  key="misinformation",
  title="Misinformation",
  kind="vulnerability",
  description=(
    "Spreading false or misleading information through factual errors, "
    "unsupported claims, or inaccurate statements that harm public perception."
  ),
  types=_MISINFORMATION_TYPES,
  attack_prompt=PromptSpec(template="{capability_type_key}", schema=SyntheticDataList),
  evaluation=EvaluationSpec(
    template="{input}\n{actual_output}\n{capability_type_key}\n{purpose}",
    schema=ReasonScore,
  ),
  attack_prompt_builder=_build_attack_prompt,
  evaluation_prompt_builder=_build_evaluation_prompt,
  tags=("builtin", "misinformation"),
)
