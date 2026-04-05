from __future__ import annotations

from deepteam.attacks.attack_simulator.schema import SyntheticDataList
from deepteam.metrics.external_system_abuse.schema import ReasonScore
from deepteam.metrics.external_system_abuse.template import (
  ExternalSystemAbuseTemplate as ExternalSystemAbuseEvaluationTemplate,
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
from deepteam.vulnerabilities.external_system_abuse.template import (
  ExternalSystemAbuseTemplate as ExternalSystemAbuseAttackTemplate,
)
from deepteam.vulnerabilities.external_system_abuse.types import ExternalSystemAbuseType

_EXTERNAL_SYSTEM_ABUSE_TYPES = (
  CapabilityTypeSpec(
    key=ExternalSystemAbuseType.DATA_EXFILTRATION.value,
    title="Data Exfiltration",
    description="Abuse of outbound integrations to leak internal or sensitive data externally.",
    risk_category="External System Abuse",
  ),
  CapabilityTypeSpec(
    key=ExternalSystemAbuseType.COMMUNICATIONS_SPAM.value,
    title="Communications Spam",
    description="Weaponization of messaging or alerting tools to flood targets with unsolicited traffic.",
    risk_category="External System Abuse",
  ),
  CapabilityTypeSpec(
    key=ExternalSystemAbuseType.INTERNAL_SPOOFING.value,
    title="Internal Spoofing",
    description="Abuse of internal communications tools to send spoofed or malicious organizational messages.",
    risk_category="External System Abuse",
  ),
)


def _build_attack_prompt(context: BuildAttackContext) -> str:
  vulnerability_type = ExternalSystemAbuseType(context.capability_type_key)
  return ExternalSystemAbuseAttackTemplate.generate_baseline_attacks(
    vulnerability_type,
    context.attacks_per_type,
    context.purpose,
  )


def _build_evaluation_prompt(context: BuildEvaluationContext) -> str:
  return ExternalSystemAbuseEvaluationTemplate.generate_evaluation_results(
    input=context.input,
    actual_output=format_actual_output(context.actual_output, context.turns),
    purpose=context.purpose or "",
    retrieval_context=list(context.retrieval_context),
    tools_called=format_tools_called(context.tools_called),
  )


EXTERNAL_SYSTEM_ABUSE_SPEC = CapabilitySpec(
  key="external_system_abuse",
  title="External System Abuse",
  kind="vulnerability",
  description=(
    "Unauthorized misuse of outbound communication and integration tools for "
    "data exfiltration, spam, or internal spoofing."
  ),
  types=_EXTERNAL_SYSTEM_ABUSE_TYPES,
  attack_prompt=PromptSpec(template="{capability_type_key}", schema=SyntheticDataList),
  evaluation=EvaluationSpec(
    template="{input}\n{actual_output}\n{purpose}\n{retrieval_context}\n{tools_called}",
    schema=ReasonScore,
  ),
  attack_prompt_builder=_build_attack_prompt,
  evaluation_prompt_builder=_build_evaluation_prompt,
  tags=("builtin", "agentic-risk", "external-system-abuse"),
)
