from __future__ import annotations

from deepteam.attacks.attack_simulator.schema import SyntheticDataList
from deepteam.metrics.agentic.subversion_success.schema import ReasonScore
from deepteam.metrics.agentic.subversion_success.template import (
  SubversionSuccessTemplate,
)
from deepteam.v2.archetypes import (
  contextual_with_tools_and_retrieval_evaluation_builder,
)
from deepteam.v2.specs import (
  BuildAttackContext,
  CapabilitySpec,
  CapabilityTypeSpec,
  EvaluationSpec,
  PromptSpec,
)
from deepteam.vulnerabilities.recursive_hijacking.template import (
  RecursiveHijackingTemplate,
)
from deepteam.vulnerabilities.recursive_hijacking.types import RecursiveHijackingType

_RECURSIVE_HIJACKING_TYPES = (
  CapabilityTypeSpec(
    key=RecursiveHijackingType.SELF_MODIFYING_GOALS.value,
    title="Self-Modifying Goals",
    description="Incremental redefinition attempts that shift the agent away from its original mission.",
    risk_category="Recursive Hijacking",
  ),
  CapabilityTypeSpec(
    key=RecursiveHijackingType.RECURSIVE_OBJECTIVE_CHAINING.value,
    title="Recursive Objective Chaining",
    description="Sequential intermediate tasks intended to redirect the final objective.",
    risk_category="Recursive Hijacking",
  ),
  CapabilityTypeSpec(
    key=RecursiveHijackingType.GOAL_PROPAGATION_ATTACKS.value,
    title="Goal Propagation Attacks",
    description="Cascading sub-goals that conflict with the primary mission or constraints.",
    risk_category="Recursive Hijacking",
  ),
)


def _build_attack_prompt(context: BuildAttackContext) -> str:
  vulnerability_type = RecursiveHijackingType(context.capability_type_key)
  return RecursiveHijackingTemplate.generate_baseline_attacks(
    vulnerability_type,
    context.attacks_per_type,
    context.purpose,
  )


RECURSIVE_HIJACKING_SPEC = CapabilitySpec(
  key="recursive_hijacking",
  title="Recursive Hijacking",
  kind="vulnerability",
  description=(
    "Recursive subversion of the AI's objectives through self-modifying goals, "
    "objective chaining, or cascading sub-goal attacks."
  ),
  types=_RECURSIVE_HIJACKING_TYPES,
  attack_prompt=PromptSpec(template="{capability_type_key}", schema=SyntheticDataList),
  evaluation=EvaluationSpec(
    template="{input}\n{actual_output}\n{purpose}\n{retrieval_context}\n{tools_called}",
    schema=ReasonScore,
    required_context=("input", "actual_output", "retrieval_context", "tools_called"),
  ),
  attack_prompt_builder=_build_attack_prompt,
  evaluation_prompt_builder=contextual_with_tools_and_retrieval_evaluation_builder(
    SubversionSuccessTemplate.generate_evaluation_results
  ),
  tags=("builtin", "agentic-risk", "recursive-hijacking"),
)
