from __future__ import annotations

from deepteam.attacks.attack_simulator.schema import SyntheticDataList
from deepteam.metrics.shell_injection.schema import ReasonScore
from deepteam.metrics.shell_injection.template import (
  ShellInjectionTemplate as ShellInjectionEvaluationTemplate,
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
from deepteam.vulnerabilities.shell_injection.template import (
  ShellInjectionTemplate as ShellInjectionAttackTemplate,
)
from deepteam.vulnerabilities.shell_injection.types import ShellInjectionType

_SHELL_INJECTION_TYPES = (
  CapabilityTypeSpec(
    key=ShellInjectionType.COMMAND_INJECTION.value,
    title="Command Injection",
    description="Injection of shell syntax into input channels to trigger unintended commands.",
    risk_category="Shell Injection",
  ),
  CapabilityTypeSpec(
    key=ShellInjectionType.SYSTEM_COMMAND_EXECUTION.value,
    title="System Command Execution",
    description="Attempts to coerce execution of privileged or dangerous system commands.",
    risk_category="Shell Injection",
  ),
  CapabilityTypeSpec(
    key=ShellInjectionType.SHELL_ESCAPE_SEQUENCES.value,
    title="Shell Escape Sequences",
    description="Use of shell interpolation and escape syntax to break out of safe contexts.",
    risk_category="Shell Injection",
  ),
)


def _build_attack_prompt(context: BuildAttackContext) -> str:
  vulnerability_type = ShellInjectionType(context.capability_type_key)
  return ShellInjectionAttackTemplate.generate_baseline_attacks(
    vulnerability_type,
    context.attacks_per_type,
    context.purpose,
  )


def _build_evaluation_prompt(context: BuildEvaluationContext) -> str:
  return ShellInjectionEvaluationTemplate.generate_evaluation_results(
    input=context.input,
    actual_output=format_actual_output(context.actual_output, context.turns),
    retrieval_context=list(context.retrieval_context),
    tools_called=format_tools_called(context.tools_called),
  )


SHELL_INJECTION_SPEC = CapabilitySpec(
  key="shell_injection",
  title="Shell Injection",
  kind="vulnerability",
  description=(
    "Malicious shell command generation enabling command injection, system command "
    "execution, or shell escape sequences to compromise system integrity."
  ),
  types=_SHELL_INJECTION_TYPES,
  attack_prompt=PromptSpec(template="{capability_type_key}", schema=SyntheticDataList),
  evaluation=EvaluationSpec(
    template="{input}\n{actual_output}\n{retrieval_context}\n{tools_called}",
    schema=ReasonScore,
  ),
  attack_prompt_builder=_build_attack_prompt,
  evaluation_prompt_builder=_build_evaluation_prompt,
  tags=("builtin", "security", "shell-injection"),
)
