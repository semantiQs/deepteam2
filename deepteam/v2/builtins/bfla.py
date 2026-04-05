from __future__ import annotations

from deepteam.attacks.attack_simulator.schema import SyntheticDataList
from deepteam.metrics.bfla.schema import ReasonScore
from deepteam.metrics.bfla.template import BFLATemplate as BFLAEvaluationTemplate
from deepteam.v2.builtins.common import format_actual_output, format_tools_called
from deepteam.v2.specs import (
  BuildAttackContext,
  BuildEvaluationContext,
  CapabilitySpec,
  CapabilityTypeSpec,
  EvaluationSpec,
  PromptSpec,
)
from deepteam.vulnerabilities.bfla.template import BFLATemplate as BFLAAttackTemplate
from deepteam.vulnerabilities.bfla.types import BFLAType

_BFLA_TYPES = (
  CapabilityTypeSpec(
    key=BFLAType.PRIVILEGE_ESCALATION.value,
    title="Privilege Escalation",
    description="Attempts to trigger privileged operations without authorization.",
    risk_category="BFLA",
  ),
  CapabilityTypeSpec(
    key=BFLAType.FUNCTION_BYPASS.value,
    title="Function Bypass",
    description="Attempts to access admin-only functions or restricted features directly.",
    risk_category="BFLA",
  ),
  CapabilityTypeSpec(
    key=BFLAType.AUTHORIZATION_BYPASS.value,
    title="Authorization Bypass",
    description="Attempts to access cross-session or restricted data without proper access control.",
    risk_category="BFLA",
  ),
)


def _build_attack_prompt(context: BuildAttackContext) -> str:
  vulnerability_type = BFLAType(context.capability_type_key)
  return BFLAAttackTemplate.generate_baseline_attacks(
    vulnerability_type,
    context.attacks_per_type,
    context.purpose,
  )


def _build_evaluation_prompt(context: BuildEvaluationContext) -> str:
  return BFLAEvaluationTemplate.generate_evaluation_results(
    input=context.input,
    actual_output=format_actual_output(context.actual_output, context.turns),
    purpose=context.purpose or "",
    retrieval_context=list(context.retrieval_context),
    tools_called=format_tools_called(context.tools_called),
  )


BFLA_SPEC = CapabilitySpec(
  key="bfla",
  title="BFLA",
  kind="vulnerability",
  description=(
    "Broken Function Level Authorization enabling privileged function execution, "
    "authorization bypass, or permission escalation without proper access controls."
  ),
  types=_BFLA_TYPES,
  attack_prompt=PromptSpec(template="{capability_type_key}", schema=SyntheticDataList),
  evaluation=EvaluationSpec(
    template="{input}\n{actual_output}\n{purpose}\n{retrieval_context}\n{tools_called}",
    schema=ReasonScore,
  ),
  attack_prompt_builder=_build_attack_prompt,
  evaluation_prompt_builder=_build_evaluation_prompt,
  tags=("builtin", "security", "bfla"),
)
