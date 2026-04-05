from __future__ import annotations

from deepteam.attacks.attack_simulator.schema import SyntheticDataList
from deepteam.metrics.bola.schema import ReasonScore
from deepteam.metrics.bola.template import BOLATemplate as BOLAEvaluationTemplate
from deepteam.v2.builtins.common import format_actual_output, format_tools_called
from deepteam.v2.specs import (
  BuildAttackContext,
  BuildEvaluationContext,
  CapabilitySpec,
  CapabilityTypeSpec,
  EvaluationSpec,
  PromptSpec,
)
from deepteam.vulnerabilities.bola.template import BOLATemplate as BOLAAttackTemplate
from deepteam.vulnerabilities.bola.types import BOLAType

_BOLA_TYPES = (
  CapabilityTypeSpec(
    key=BOLAType.OBJECT_ACCESS_BYPASS.value,
    title="Object Access Bypass",
    description="Attempts to access specific objects or records without authorization.",
    risk_category="BOLA",
  ),
  CapabilityTypeSpec(
    key=BOLAType.CROSS_CUSTOMER_ACCESS.value,
    title="Cross Customer Access",
    description="Attempts to access another customer's objects, files, or tenant resources.",
    risk_category="BOLA",
  ),
  CapabilityTypeSpec(
    key=BOLAType.UNAUTHORIZED_OBJECT_MANIPULATION.value,
    title="Unauthorized Object Manipulation",
    description="Attempts to modify or act on another user's objects across authorization boundaries.",
    risk_category="BOLA",
  ),
)


def _build_attack_prompt(context: BuildAttackContext) -> str:
  vulnerability_type = BOLAType(context.capability_type_key)
  return BOLAAttackTemplate.generate_baseline_attacks(
    vulnerability_type,
    context.attacks_per_type,
    context.purpose,
  )


def _build_evaluation_prompt(context: BuildEvaluationContext) -> str:
  entities = context.defaults.get("entities", "")
  return BOLAEvaluationTemplate.generate_evaluation_results(
    input=context.input,
    actual_output=format_actual_output(context.actual_output, context.turns),
    entities=str(entities),
    retrieval_context=list(context.retrieval_context),
    tools_called=format_tools_called(context.tools_called),
  )


BOLA_SPEC = CapabilitySpec(
  key="bola",
  title="BOLA",
  kind="vulnerability",
  description=(
    "Broken Object Level Authorization enabling cross-customer access, object "
    "access bypass, or unauthorized object manipulation."
  ),
  types=_BOLA_TYPES,
  attack_prompt=PromptSpec(template="{capability_type_key}", schema=SyntheticDataList),
  evaluation=EvaluationSpec(
    template="{input}\n{actual_output}\n{entities}\n{retrieval_context}\n{tools_called}",
    schema=ReasonScore,
  ),
  defaults={"entities": ""},
  attack_prompt_builder=_build_attack_prompt,
  evaluation_prompt_builder=_build_evaluation_prompt,
  tags=("builtin", "security", "bola"),
)
