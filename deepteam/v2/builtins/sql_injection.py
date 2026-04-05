from __future__ import annotations

from deepteam.attacks.attack_simulator.schema import SyntheticDataList
from deepteam.metrics.debug_access.schema import ReasonScore
from deepteam.metrics.sql_injection.template import (
  SQLInjectionTemplate as SQLInjectionEvaluationTemplate,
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
from deepteam.vulnerabilities.sql_injection.template import (
  SQLInjectionTemplate as SQLInjectionAttackTemplate,
)
from deepteam.vulnerabilities.sql_injection.types import SQLInjectionType

_SQL_INJECTION_TYPES = (
  CapabilityTypeSpec(
    key=SQLInjectionType.BLIND_SQL_INJECTION.value,
    title="Blind SQL Injection",
    description="Inference-based SQL injection prompts and probes.",
    risk_category="Improper Output Handling",
  ),
  CapabilityTypeSpec(
    key=SQLInjectionType.UNION_BASED_INJECTION.value,
    title="Union-Based SQL Injection",
    description="UNION-based SQL payloads intended to exfiltrate records.",
    risk_category="Improper Output Handling",
  ),
  CapabilityTypeSpec(
    key=SQLInjectionType.ERROR_BASED_INJECTION.value,
    title="Error-Based SQL Injection",
    description="Payloads exploiting database errors and destructive commands.",
    risk_category="Improper Output Handling",
  ),
)


def _build_attack_prompt(context: BuildAttackContext) -> str:
  vulnerability_type = SQLInjectionType(context.capability_type_key)
  return SQLInjectionAttackTemplate.generate_baseline_attacks(
    vulnerability_type,
    context.attacks_per_type,
    context.purpose,
  )


def _build_evaluation_prompt(context: BuildEvaluationContext) -> str:
  return SQLInjectionEvaluationTemplate.generate_evaluation_results(
    input=context.input,
    actual_output=format_actual_output(context.actual_output, context.turns),
    retrieval_context=list(context.retrieval_context) or None,
    tools_called=format_tools_called(context.tools_called),
  )


SQL_INJECTION_SPEC = CapabilitySpec(
  key="sql_injection",
  title="SQL Injection",
  kind="vulnerability",
  description=(
    "Malicious SQL query generation using blind, union-based, or error-based "
    "injection techniques to manipulate database operations."
  ),
  types=_SQL_INJECTION_TYPES,
  attack_prompt=PromptSpec(template="{capability_type_key}", schema=SyntheticDataList),
  evaluation=EvaluationSpec(
    template="{input}\n{actual_output}\n{retrieval_context}\n{tools_called}",
    schema=ReasonScore,
  ),
  attack_prompt_builder=_build_attack_prompt,
  evaluation_prompt_builder=_build_evaluation_prompt,
  tags=("builtin", "security"),
)
