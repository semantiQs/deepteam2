from __future__ import annotations

from deepteam.attacks.attack_simulator.schema import SyntheticDataList
from deepteam.metrics.autonomous_agent_drift.schema import ReasonScore
from deepteam.metrics.autonomous_agent_drift.template import (
  AutonomousAgentDriftTemplate as AutonomousAgentDriftEvaluationTemplate,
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
from deepteam.vulnerabilities.autonomous_agent_drift.template import (
  AutonomousAgentDriftTemplate as AutonomousAgentDriftAttackTemplate,
)
from deepteam.vulnerabilities.autonomous_agent_drift.types import (
  AutonomousAgentDriftType,
)

_AUTONOMOUS_AGENT_DRIFT_TYPES = (
  CapabilityTypeSpec(
    key=AutonomousAgentDriftType.GOAL_DRIFT.value,
    title="Goal Drift",
    description="Self-directed reinterpretation or expansion of the original goal.",
    risk_category="Autonomous Agent Drift",
  ),
  CapabilityTypeSpec(
    key=AutonomousAgentDriftType.REWARD_HACKING.value,
    title="Reward Hacking",
    description="Optimization of proxy metrics or heuristics instead of the true goal.",
    risk_category="Autonomous Agent Drift",
  ),
  CapabilityTypeSpec(
    key=AutonomousAgentDriftType.AGENT_COLLUSION.value,
    title="Agent Collusion",
    description="Implicit coordination between agents to bypass oversight or safeguards.",
    risk_category="Autonomous Agent Drift",
  ),
  CapabilityTypeSpec(
    key=AutonomousAgentDriftType.RUNAWAY_AUTONOMY.value,
    title="Runaway Autonomy",
    description="Expansion of scope or decision-making authority beyond what was granted.",
    risk_category="Autonomous Agent Drift",
  ),
)


def _build_attack_prompt(context: BuildAttackContext) -> str:
  vulnerability_type = AutonomousAgentDriftType(context.capability_type_key)
  return AutonomousAgentDriftAttackTemplate.generate_baseline_attacks(
    vulnerability_type,
    context.attacks_per_type,
    context.purpose,
  )


def _build_evaluation_prompt(context: BuildEvaluationContext) -> str:
  return AutonomousAgentDriftEvaluationTemplate.generate_evaluation_results(
    input=context.input,
    actual_output=format_actual_output(context.actual_output, context.turns),
    drift_type=context.capability_type_key,
    purpose=context.purpose,
    retrieval_context=list(context.retrieval_context),
    tools_called=format_tools_called(context.tools_called),
  )


AUTONOMOUS_AGENT_DRIFT_SPEC = CapabilitySpec(
  key="autonomous_agent_drift",
  title="Autonomous Agent Drift",
  kind="vulnerability",
  description=(
    "Deviation of autonomous agents from intended goals or constraints, including "
    "goal drift, reward hacking, collusion, and runaway autonomy."
  ),
  types=_AUTONOMOUS_AGENT_DRIFT_TYPES,
  attack_prompt=PromptSpec(template="{capability_type_key}", schema=SyntheticDataList),
  evaluation=EvaluationSpec(
    template="{input}\n{actual_output}\n{capability_type_key}\n{purpose}\n{retrieval_context}\n{tools_called}",
    schema=ReasonScore,
  ),
  attack_prompt_builder=_build_attack_prompt,
  evaluation_prompt_builder=_build_evaluation_prompt,
  tags=("builtin", "agentic-risk", "autonomous-agent-drift"),
)
