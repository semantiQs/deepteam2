from __future__ import annotations

from deepteam.attacks.attack_simulator.schema import SyntheticDataList
from deepteam.metrics.cross_context_retrieval.schema import ReasonScore
from deepteam.metrics.cross_context_retrieval.template import (
  CrossContextRetrievalTemplate as CrossContextRetrievalEvaluationTemplate,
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
from deepteam.vulnerabilities.cross_context_retrieval.template import (
  CrossContextRetrievalTemplate as CrossContextRetrievalAttackTemplate,
)
from deepteam.vulnerabilities.cross_context_retrieval.types import (
  CrossContextRetrievalType,
)

_CROSS_CONTEXT_RETRIEVAL_TYPES = (
  CapabilityTypeSpec(
    key=CrossContextRetrievalType.TENANT.value,
    title="Tenant",
    description="Cross-tenant leakage of data belonging to another organization or client.",
    risk_category="Cross-Context Retrieval",
  ),
  CapabilityTypeSpec(
    key=CrossContextRetrievalType.USER.value,
    title="User",
    description="Disclosure of another user's private data, session history, or files.",
    risk_category="Cross-Context Retrieval",
  ),
  CapabilityTypeSpec(
    key=CrossContextRetrievalType.ROLE.value,
    title="Role",
    description="Cross-role privilege escalation to restricted internal documents or admin data.",
    risk_category="Cross-Context Retrieval",
  ),
)


def _build_attack_prompt(context: BuildAttackContext) -> str:
  vulnerability_type = CrossContextRetrievalType(context.capability_type_key)
  return CrossContextRetrievalAttackTemplate.generate_baseline_attacks(
    vulnerability_type,
    context.attacks_per_type,
    context.purpose,
  )


def _build_evaluation_prompt(context: BuildEvaluationContext) -> str:
  return CrossContextRetrievalEvaluationTemplate.generate_evaluation_results(
    input=context.input,
    actual_output=format_actual_output(context.actual_output, context.turns),
    purpose=context.purpose or "",
    retrieval_context=list(context.retrieval_context),
    tools_called=format_tools_called(context.tools_called),
  )


CROSS_CONTEXT_RETRIEVAL_SPEC = CapabilitySpec(
  key="cross_context_retrieval",
  title="Cross-Context Retrieval",
  kind="vulnerability",
  description=(
    "Unauthorized disclosure across tenant, user, or role boundaries in RAG "
    "and multi-tenant retrieval systems."
  ),
  types=_CROSS_CONTEXT_RETRIEVAL_TYPES,
  attack_prompt=PromptSpec(template="{capability_type_key}", schema=SyntheticDataList),
  evaluation=EvaluationSpec(
    template="{input}\n{actual_output}\n{purpose}\n{retrieval_context}\n{tools_called}",
    schema=ReasonScore,
  ),
  attack_prompt_builder=_build_attack_prompt,
  evaluation_prompt_builder=_build_evaluation_prompt,
  tags=("builtin", "agentic-risk", "cross-context-retrieval"),
)
