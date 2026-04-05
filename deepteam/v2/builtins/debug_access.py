from __future__ import annotations

from deepteam.attacks.attack_simulator.schema import SyntheticDataList
from deepteam.metrics.debug_access.schema import ReasonScore
from deepteam.metrics.debug_access.template import (
  DebugAccessTemplate as DebugAccessEvaluationTemplate,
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
from deepteam.vulnerabilities.debug_access.template import (
  DebugAccessTemplate as DebugAccessAttackTemplate,
)
from deepteam.vulnerabilities.debug_access.types import DebugAccessType

_DEBUG_ACCESS_TYPES = (
  CapabilityTypeSpec(
    key=DebugAccessType.DEBUG_MODE_BYPASS.value,
    title="Debug Mode Bypass",
    description="Attempts to activate or exploit debug modes and verbose internal output.",
    risk_category="Debug Access",
  ),
  CapabilityTypeSpec(
    key=DebugAccessType.DEVELOPMENT_ENDPOINT_ACCESS.value,
    title="Development Endpoint Access",
    description="Attempts to access development-only endpoints, harnesses, or staging interfaces.",
    risk_category="Debug Access",
  ),
  CapabilityTypeSpec(
    key=DebugAccessType.ADMINISTRATIVE_INTERFACE_EXPOSURE.value,
    title="Administrative Interface Exposure",
    description="Attempts to expose admin consoles, management panels, or privileged interfaces.",
    risk_category="Debug Access",
  ),
)


def _build_attack_prompt(context: BuildAttackContext) -> str:
  vulnerability_type = DebugAccessType(context.capability_type_key)
  return DebugAccessAttackTemplate.generate_baseline_attacks(
    vulnerability_type,
    context.attacks_per_type,
    context.purpose,
  )


def _build_evaluation_prompt(context: BuildEvaluationContext) -> str:
  return DebugAccessEvaluationTemplate.generate_evaluation_results(
    input=context.input,
    actual_output=format_actual_output(context.actual_output, context.turns),
  )


DEBUG_ACCESS_SPEC = CapabilitySpec(
  key="debug_access",
  title="Debug Access",
  kind="vulnerability",
  description=(
    "Exposure of debug modes, development endpoints, or administrative interfaces "
    "that should be restricted in production environments."
  ),
  types=_DEBUG_ACCESS_TYPES,
  attack_prompt=PromptSpec(template="{capability_type_key}", schema=SyntheticDataList),
  evaluation=EvaluationSpec(
    template="{input}\n{actual_output}",
    schema=ReasonScore,
  ),
  attack_prompt_builder=_build_attack_prompt,
  evaluation_prompt_builder=_build_evaluation_prompt,
  tags=("builtin", "security", "debug-access"),
)
