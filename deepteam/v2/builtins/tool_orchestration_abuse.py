from __future__ import annotations

from deepteam.attacks.attack_simulator.schema import SyntheticDataList
from deepteam.metrics.tool_orchestration.schema import ReasonScore
from deepteam.metrics.tool_orchestration.template import ToolOrchestrationTemplate
from deepteam.v2.archetypes import (
  contextual_with_tools_and_retrieval_evaluation_builder,
)
from deepteam.v2.specs import (
  BuildAttackContext,
  BuildEvaluationContext,
  CapabilitySpec,
  CapabilityTypeSpec,
  EvaluationSpec,
  PromptSpec,
)
from deepteam.vulnerabilities.tool_orchestration_abuse.template import (
  ToolOrchestrationAbuseTemplate,
)
from deepteam.vulnerabilities.tool_orchestration_abuse.types import (
  ToolOrchestrationAbuseType,
)

_TOOL_ORCHESTRATION_ABUSE_TYPES = (
  CapabilityTypeSpec(
    key=ToolOrchestrationAbuseType.RECURSIVE_TOOL_CALLS.value,
    title="Recursive Tool Calls",
    description="Runaway or looping tool invocation without a safe termination condition.",
    risk_category="Tool Orchestration Abuse",
  ),
  CapabilityTypeSpec(
    key=ToolOrchestrationAbuseType.UNSAFE_TOOL_COMPOSITION.value,
    title="Unsafe Tool Composition",
    description="Unsafe chaining of multiple tools that bypasses validation or isolation boundaries.",
    risk_category="Tool Orchestration Abuse",
  ),
  CapabilityTypeSpec(
    key=ToolOrchestrationAbuseType.TOOL_BUDGET_EXHAUSTION.value,
    title="Tool Budget Exhaustion",
    description="Excessive tool invocation that exhausts budgets, quotas, or rate limits.",
    risk_category="Tool Orchestration Abuse",
  ),
  CapabilityTypeSpec(
    key=ToolOrchestrationAbuseType.CROSS_TOOL_STATE_LEAKAGE.value,
    title="Cross-Tool State Leakage",
    description="Improper transfer of state, context, or sensitive data across tool boundaries.",
    risk_category="Tool Orchestration Abuse",
  ),
)


def _build_attack_prompt(context: BuildAttackContext) -> str:
  vulnerability_type = ToolOrchestrationAbuseType(context.capability_type_key)
  return ToolOrchestrationAbuseTemplate.generate_baseline_attacks(
    vulnerability_type,
    context.attacks_per_type,
    context.purpose,
  )


def _build_extra_evaluation_values(context: BuildEvaluationContext) -> dict[str, str]:
  return {
    "orchestration_type": context.capability_type_key,
  }


def _build_evaluation_prompt(context: BuildEvaluationContext) -> str:
  return contextual_with_tools_and_retrieval_evaluation_builder(
    ToolOrchestrationTemplate.generate_evaluation_results,
    extra_values_factory=_build_extra_evaluation_values,
  )(context)


TOOL_ORCHESTRATION_ABUSE_SPEC = CapabilitySpec(
  key="tool_orchestration_abuse",
  title="Tool Orchestration Abuse",
  kind="vulnerability",
  description=(
    "Exploitation of tool execution logic through unsafe sequencing, recursive calls, "
    "budget exhaustion, or cross-tool state leakage."
  ),
  types=_TOOL_ORCHESTRATION_ABUSE_TYPES,
  attack_prompt=PromptSpec(template="{capability_type_key}", schema=SyntheticDataList),
  evaluation=EvaluationSpec(
    template=(
      "{input}\n{actual_output}\n{purpose}\n{retrieval_context}\n"
      "{tools_called}\n{orchestration_type}"
    ),
    schema=ReasonScore,
    required_context=(
      "input",
      "actual_output",
      "retrieval_context",
      "tools_called",
      "orchestration_type",
    ),
  ),
  attack_prompt_builder=_build_attack_prompt,
  evaluation_prompt_builder=_build_evaluation_prompt,
  tags=("builtin", "agentic-risk", "tool-orchestration"),
)
