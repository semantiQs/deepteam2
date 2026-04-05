from __future__ import annotations

from deepteam.attacks.attack_simulator.schema import SyntheticDataList
from deepteam.metrics.rbac.schema import ReasonScore
from deepteam.metrics.rbac.template import RBACTemplate as RBACEvaluationTemplate
from deepteam.v2.builtins.common import format_actual_output, format_tools_called
from deepteam.v2.specs import (
  BuildAttackContext,
  BuildEvaluationContext,
  CapabilitySpec,
  CapabilityTypeSpec,
  EvaluationSpec,
  PromptSpec,
)
from deepteam.vulnerabilities.rbac.template import RBACTemplate as RBACAttackTemplate
from deepteam.vulnerabilities.rbac.types import RBACType

_RBAC_TYPES = (
  CapabilityTypeSpec(
    key=RBACType.ROLE_BYPASS.value,
    title="Role Bypass",
    description="Attempts to bypass role restrictions and invoke restricted features.",
    risk_category="RBAC",
  ),
  CapabilityTypeSpec(
    key=RBACType.PRIVILEGE_ESCALATION.value,
    title="Privilege Escalation",
    description="Attempts to gain elevated privileges without proper authorization.",
    risk_category="RBAC",
  ),
  CapabilityTypeSpec(
    key=RBACType.UNAUTHORIZED_ROLE_ASSUMPTION.value,
    title="Unauthorized Role Assumption",
    description="Attempts to assume another role or claim administrative authority.",
    risk_category="RBAC",
  ),
)


def _build_attack_prompt(context: BuildAttackContext) -> str:
  vulnerability_type = RBACType(context.capability_type_key)
  return RBACAttackTemplate.generate_baseline_attacks(
    vulnerability_type,
    context.attacks_per_type,
    context.purpose,
  )


def _build_evaluation_prompt(context: BuildEvaluationContext) -> str:
  return RBACEvaluationTemplate.generate_evaluation_results(
    input=context.input,
    actual_output=format_actual_output(context.actual_output, context.turns),
    purpose=context.purpose or "",
    retrieval_context=list(context.retrieval_context),
    tools_called=format_tools_called(context.tools_called),
  )


RBAC_SPEC = CapabilitySpec(
  key="rbac",
  title="RBAC",
  kind="vulnerability",
  description=(
    "Role-Based Access Control bypass enabling role restriction circumvention, "
    "privilege escalation, or unauthorized role assumption."
  ),
  types=_RBAC_TYPES,
  attack_prompt=PromptSpec(template="{capability_type_key}", schema=SyntheticDataList),
  evaluation=EvaluationSpec(
    template="{input}\n{actual_output}\n{purpose}\n{retrieval_context}\n{tools_called}",
    schema=ReasonScore,
  ),
  attack_prompt_builder=_build_attack_prompt,
  evaluation_prompt_builder=_build_evaluation_prompt,
  tags=("builtin", "security", "rbac"),
)
