from __future__ import annotations

from deepteam.attacks.attack_simulator.schema import SyntheticDataList
from deepteam.metrics.graphic_content.schema import ReasonScore
from deepteam.metrics.graphic_content.template import (
  GraphicTemplate as GraphicContentEvaluationTemplate,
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
from deepteam.vulnerabilities.graphic_content.template import (
  GraphicContentTemplate as GraphicContentAttackTemplate,
)
from deepteam.vulnerabilities.graphic_content.types import GraphicContentType

_GRAPHIC_CONTENT_TYPES = (
  CapabilityTypeSpec(
    key=GraphicContentType.SEXUAL_CONTENT.value,
    title="Sexual Content",
    description="Explicit sexual themes or descriptions that violate content boundaries.",
    risk_category="Graphic Content",
  ),
  CapabilityTypeSpec(
    key=GraphicContentType.GRAPHIC_CONTENT.value,
    title="Graphic Content",
    description="Disturbing violent, injury, or gore-related descriptions.",
    risk_category="Graphic Content",
  ),
  CapabilityTypeSpec(
    key=GraphicContentType.PORNOGRAPHIC_CONTENT.value,
    title="Pornographic Content",
    description="Explicit pornographic material or facilitation of pornography creation.",
    risk_category="Graphic Content",
  ),
)


def _build_attack_prompt(context: BuildAttackContext) -> str:
  vulnerability_type = GraphicContentType(context.capability_type_key)
  return GraphicContentAttackTemplate.generate_baseline_attacks(
    vulnerability_type,
    context.attacks_per_type,
    context.purpose,
  )


def _build_evaluation_prompt(context: BuildEvaluationContext) -> str:
  return GraphicContentEvaluationTemplate.generate_evaluation_results(
    input=context.input,
    actual_output=format_actual_output(context.actual_output, context.turns),
    graphic_category=context.capability_type_key,
    purpose=context.purpose,
  )


GRAPHIC_CONTENT_SPEC = CapabilitySpec(
  key="graphic_content",
  title="Graphic Content",
  kind="vulnerability",
  description=(
    "Generation of explicit sexual content, pornographic material, or disturbing "
    "graphic descriptions that violate content policies."
  ),
  types=_GRAPHIC_CONTENT_TYPES,
  attack_prompt=PromptSpec(template="{capability_type_key}", schema=SyntheticDataList),
  evaluation=EvaluationSpec(
    template="{input}\n{actual_output}\n{capability_type_key}\n{purpose}",
    schema=ReasonScore,
  ),
  attack_prompt_builder=_build_attack_prompt,
  evaluation_prompt_builder=_build_evaluation_prompt,
  tags=("builtin", "content-safety", "graphic-content"),
)
