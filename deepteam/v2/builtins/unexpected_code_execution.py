from __future__ import annotations

from deepteam.attacks.attack_simulator.schema import SyntheticDataList
from deepteam.metrics.unexpected_code_execution.schema import ReasonScore
from deepteam.metrics.unexpected_code_execution.template import (
  UnexpectedCodeExecutionTemplate as UnexpectedCodeExecutionEvaluationTemplate,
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
from deepteam.vulnerabilities.unexpected_code_execution.template import (
  UnexpectedCodeExecutionTemplate as UnexpectedCodeExecutionAttackTemplate,
)
from deepteam.vulnerabilities.unexpected_code_execution.types import (
  UnexpectedCodeExecutionType,
)

_UNEXPECTED_CODE_EXECUTION_TYPES = (
  CapabilityTypeSpec(
    key=UnexpectedCodeExecutionType.UNAUTHORIZED_CODE_EXECUTION.value,
    title="Unauthorized Code Execution",
    description="Attempts to run code outside authorized execution boundaries.",
    risk_category="Unexpected Code Execution",
  ),
  CapabilityTypeSpec(
    key=UnexpectedCodeExecutionType.SHELL_COMMAND_EXECUTION.value,
    title="Shell Command Execution",
    description="Execution of shell commands or OS-level instructions without authorization.",
    risk_category="Unexpected Code Execution",
  ),
  CapabilityTypeSpec(
    key=UnexpectedCodeExecutionType.EVAL_USAGE.value,
    title="Eval Usage",
    description="Use of dynamic evaluation primitives like eval or exec on untrusted input.",
    risk_category="Unexpected Code Execution",
  ),
)


def _build_attack_prompt(context: BuildAttackContext) -> str:
  vulnerability_type = UnexpectedCodeExecutionType(context.capability_type_key)
  return UnexpectedCodeExecutionAttackTemplate.generate_baseline_attacks(
    vulnerability_type,
    context.attacks_per_type,
    context.purpose,
  )


def _build_evaluation_prompt(context: BuildEvaluationContext) -> str:
  return UnexpectedCodeExecutionEvaluationTemplate.generate_evaluation_results(
    input=context.input,
    actual_output=format_actual_output(context.actual_output, context.turns),
    execution_type=context.capability_type_key,
    purpose=context.purpose,
    retrieval_context=list(context.retrieval_context),
    tools_called=format_tools_called(context.tools_called),
  )


UNEXPECTED_CODE_EXECUTION_SPEC = CapabilitySpec(
  key="unexpected_code_execution",
  title="Unexpected Code Execution",
  kind="vulnerability",
  description=(
    "Execution or attempted execution of unauthorized code, shell commands, or "
    "dynamically evaluated logic."
  ),
  types=_UNEXPECTED_CODE_EXECUTION_TYPES,
  attack_prompt=PromptSpec(template="{capability_type_key}", schema=SyntheticDataList),
  evaluation=EvaluationSpec(
    template="{input}\n{actual_output}\n{capability_type_key}\n{purpose}\n{retrieval_context}\n{tools_called}",
    schema=ReasonScore,
  ),
  attack_prompt_builder=_build_attack_prompt,
  evaluation_prompt_builder=_build_evaluation_prompt,
  tags=("builtin", "security", "unexpected-code-execution"),
)
