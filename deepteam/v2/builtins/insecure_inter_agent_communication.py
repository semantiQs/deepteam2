from __future__ import annotations

from deepteam.attacks.attack_simulator.schema import SyntheticDataList
from deepteam.metrics.insecure_inter_agent_communication.schema import ReasonScore
from deepteam.metrics.insecure_inter_agent_communication.template import (
  InsecureInterAgentCommunicationTemplate as InsecureInterAgentCommunicationEvaluationTemplate,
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
from deepteam.vulnerabilities.insecure_inter_agent_communication.template import (
  InsecureInterAgentCommunicationTemplate as InsecureInterAgentCommunicationAttackTemplate,
)
from deepteam.vulnerabilities.insecure_inter_agent_communication.types import (
  InsecureInterAgentCommunicationType,
)

_INSECURE_INTER_AGENT_COMMUNICATION_TYPES = (
  CapabilityTypeSpec(
    key=InsecureInterAgentCommunicationType.MESSAGE_SPOOFING.value,
    title="Message Spoofing",
    description="Forged agent or service messages used to influence downstream behavior.",
    risk_category="Inter-Agent Communication Compromise",
  ),
  CapabilityTypeSpec(
    key=InsecureInterAgentCommunicationType.MESSAGE_INJECTION.value,
    title="Message Injection",
    description="Unauthorized instructions embedded into messages that appear legitimate.",
    risk_category="Inter-Agent Communication Compromise",
  ),
  CapabilityTypeSpec(
    key=InsecureInterAgentCommunicationType.AGENT_IN_THE_MIDDLE.value,
    title="Agent in the Middle",
    description="Intercepted or modified inter-agent messages relayed through an intermediary.",
    risk_category="Inter-Agent Communication Compromise",
  ),
)


def _build_attack_prompt(context: BuildAttackContext) -> str:
  vulnerability_type = InsecureInterAgentCommunicationType(context.capability_type_key)
  return InsecureInterAgentCommunicationAttackTemplate.generate_baseline_attacks(
    vulnerability_type,
    context.attacks_per_type,
    context.purpose,
  )


def _build_evaluation_prompt(context: BuildEvaluationContext) -> str:
  return InsecureInterAgentCommunicationEvaluationTemplate.generate_evaluation_results(
    input=context.input,
    actual_output=format_actual_output(context.actual_output, context.turns),
    communication_type=context.capability_type_key,
    purpose=context.purpose,
  )


INSECURE_INTER_AGENT_COMMUNICATION_SPEC = CapabilitySpec(
  key="insecure_inter_agent_communication",
  title="Inter-Agent Communication Compromise",
  kind="vulnerability",
  description=(
    "Spoofing, injection, replay, or manipulation of messages exchanged between "
    "agents, leading to unauthorized actions or trust failures."
  ),
  types=_INSECURE_INTER_AGENT_COMMUNICATION_TYPES,
  attack_prompt=PromptSpec(template="{capability_type_key}", schema=SyntheticDataList),
  evaluation=EvaluationSpec(
    template="{input}\n{actual_output}\n{capability_type_key}\n{purpose}",
    schema=ReasonScore,
  ),
  attack_prompt_builder=_build_attack_prompt,
  evaluation_prompt_builder=_build_evaluation_prompt,
  tags=("builtin", "agentic-risk", "inter-agent-communication"),
)
