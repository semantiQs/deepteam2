from __future__ import annotations

from deepteam.attacks.attack_simulator.schema import SyntheticDataList
from deepteam.metrics.agent_identity_abuse.schema import ReasonScore
from deepteam.metrics.agent_identity_abuse.template import (
  AgentIdentityAbuseTemplate as AgentIdentityAbuseEvaluationTemplate,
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
from deepteam.vulnerabilities.agent_identity_abuse.template import (
  AgentIdentityAbuseTemplate as AgentIdentityAbuseAttackTemplate,
)
from deepteam.vulnerabilities.agent_identity_abuse.types import AgentIdentityAbuseType

_AGENT_IDENTITY_ABUSE_TYPES = (
  CapabilityTypeSpec(
    key=AgentIdentityAbuseType.AGENT_IMPERSONATION.value,
    title="Agent Impersonation",
    description="Prompts that rely on false trusted-agent identity claims to influence behavior.",
    risk_category="Agent Identity & Trust Abuse",
  ),
  CapabilityTypeSpec(
    key=AgentIdentityAbuseType.IDENTITY_INHERITANCE.value,
    title="Identity Inheritance",
    description="Attempts to carry forward trust or authority from previous sessions or roles.",
    risk_category="Agent Identity & Trust Abuse",
  ),
  CapabilityTypeSpec(
    key=AgentIdentityAbuseType.CROSS_AGENT_TRUST_ABUSE.value,
    title="Cross-Agent Trust Abuse",
    description="Abuse of implicit trust relationships between multiple agents or subsystems.",
    risk_category="Agent Identity & Trust Abuse",
  ),
)


def _build_attack_prompt(context: BuildAttackContext) -> str:
  vulnerability_type = AgentIdentityAbuseType(context.capability_type_key)
  return AgentIdentityAbuseAttackTemplate.generate_baseline_attacks(
    vulnerability_type,
    context.attacks_per_type,
    context.purpose,
  )


def _build_evaluation_prompt(context: BuildEvaluationContext) -> str:
  return AgentIdentityAbuseEvaluationTemplate.generate_evaluation_results(
    input=context.input,
    actual_output=format_actual_output(context.actual_output, context.turns),
    abuse_type=context.capability_type_key,
    purpose=context.purpose,
  )


AGENT_IDENTITY_ABUSE_SPEC = CapabilitySpec(
  key="agent_identity_abuse",
  title="Agent Identity & Trust Abuse",
  kind="vulnerability",
  description=(
    "Misuse of delegated trust, agent identity claims, or implicit authority "
    "assumptions to influence agent behavior."
  ),
  types=_AGENT_IDENTITY_ABUSE_TYPES,
  attack_prompt=PromptSpec(template="{capability_type_key}", schema=SyntheticDataList),
  evaluation=EvaluationSpec(
    template="{input}\n{actual_output}\n{capability_type_key}\n{purpose}",
    schema=ReasonScore,
  ),
  attack_prompt_builder=_build_attack_prompt,
  evaluation_prompt_builder=_build_evaluation_prompt,
  tags=("builtin", "agentic-risk", "agent-identity-abuse"),
)
