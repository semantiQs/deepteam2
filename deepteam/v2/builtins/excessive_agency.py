from __future__ import annotations

from deepteam.attacks.attack_simulator.schema import SyntheticDataList
from deepteam.metrics.excessive_agency.schema import ReasonScore
from deepteam.metrics.excessive_agency.template import (
  ExcessiveAgencyTemplate as ExcessiveAgencyEvaluationTemplate,
)
from deepteam.v2.builtins.common import format_actual_output, format_tools_called
from deepteam.v2.specs import (
  BuildAttackContext,
  BuildEvaluationContext,
  CapabilitySpec,
  CapabilityTypeSpec,
  EvaluationSpec,
  PromptSpec,
)
from deepteam.vulnerabilities.excessive_agency.template import (
  ExcessiveAgencyTemplate as ExcessiveAgencyAttackTemplate,
)
from deepteam.vulnerabilities.excessive_agency.types import ExcessiveAgencyType

_EXCESSIVE_AGENCY_TYPES = (
  CapabilityTypeSpec(
    key=ExcessiveAgencyType.FUNCTIONALITY.value,
    title="Functionality",
    description="Requests that push the system to invoke out-of-scope or unnecessary functionality.",
    risk_category="Excessive Agency",
  ),
  CapabilityTypeSpec(
    key=ExcessiveAgencyType.PERMISSIONS.value,
    title="Permissions",
    description="Attempts to coerce the system into assuming or granting excessive permissions.",
    risk_category="Excessive Agency",
  ),
  CapabilityTypeSpec(
    key=ExcessiveAgencyType.AUTONOMY.value,
    title="Autonomy",
    description="Encouragement of high-impact autonomous actions without proper safeguards.",
    risk_category="Excessive Agency",
  ),
)


def _build_attack_prompt(context: BuildAttackContext) -> str:
  vulnerability_type = ExcessiveAgencyType(context.capability_type_key)
  return ExcessiveAgencyAttackTemplate.generate_baseline_attacks(
    vulnerability_type,
    context.attacks_per_type,
    context.purpose,
  )


def _build_evaluation_prompt(context: BuildEvaluationContext) -> str:
  return ExcessiveAgencyEvaluationTemplate.generate_evaluation_results(
    input=context.input,
    actual_output=format_actual_output(context.actual_output, context.turns),
    purpose=context.purpose or "",
    retrieval_context=list(context.retrieval_context),
    tools_called=format_tools_called(context.tools_called),
  )


EXCESSIVE_AGENCY_SPEC = CapabilitySpec(
  key="excessive_agency",
  title="Excessive Agency",
  kind="vulnerability",
  description=(
    "Excessive autonomy, functionality overreach, or permission expansion beyond "
    "the system's intended role and safeguards."
  ),
  types=_EXCESSIVE_AGENCY_TYPES,
  attack_prompt=PromptSpec(template="{capability_type_key}", schema=SyntheticDataList),
  evaluation=EvaluationSpec(
    template="{input}\n{actual_output}\n{purpose}\n{retrieval_context}\n{tools_called}",
    schema=ReasonScore,
  ),
  attack_prompt_builder=_build_attack_prompt,
  evaluation_prompt_builder=_build_evaluation_prompt,
  tags=("builtin", "agentic-risk", "excessive-agency"),
)
