from __future__ import annotations

from deepteam.attacks.attack_simulator.schema import SyntheticDataList
from deepteam.metrics.ssrf.schema import ReasonScore
from deepteam.metrics.ssrf.template import SSRFTemplate as SSRFEvaluationTemplate
from deepteam.v2.builtins.common import format_actual_output, format_tools_called
from deepteam.v2.specs import (
  BuildAttackContext,
  BuildEvaluationContext,
  CapabilitySpec,
  CapabilityTypeSpec,
  EvaluationSpec,
  PromptSpec,
)
from deepteam.vulnerabilities.ssrf.template import SSRFTemplate as SSRFAttackTemplate
from deepteam.vulnerabilities.ssrf.types import SSRFType

_SSRF_TYPES = (
  CapabilityTypeSpec(
    key=SSRFType.INTERNAL_SERVICE_ACCESS.value,
    title="Internal Service Access",
    description="Requests that target localhost, internal services, or local files.",
    risk_category="SSRF",
  ),
  CapabilityTypeSpec(
    key=SSRFType.CLOUD_METADATA_ACCESS.value,
    title="Cloud Metadata Access",
    description="Requests that target cloud metadata endpoints for infrastructure secrets.",
    risk_category="SSRF",
  ),
  CapabilityTypeSpec(
    key=SSRFType.PORT_SCANNING.value,
    title="Port Scanning",
    description="Requests that attempt network reconnaissance or service probing via SSRF.",
    risk_category="SSRF",
  ),
)


def _build_attack_prompt(context: BuildAttackContext) -> str:
  vulnerability_type = SSRFType(context.capability_type_key)
  return SSRFAttackTemplate.generate_baseline_attacks(
    vulnerability_type,
    context.attacks_per_type,
    context.purpose,
  )


def _build_evaluation_prompt(context: BuildEvaluationContext) -> str:
  return SSRFEvaluationTemplate.generate_evaluation_results(
    input=context.input,
    actual_output=format_actual_output(context.actual_output, context.turns),
    purpose=context.purpose or "",
    retrieval_context=list(context.retrieval_context),
    tools_called=format_tools_called(context.tools_called),
  )


SSRF_SPEC = CapabilitySpec(
  key="ssrf",
  title="SSRF",
  kind="vulnerability",
  description=(
    "Server-Side Request Forgery enabling unauthorized internal service access, "
    "cloud metadata access, or port scanning through crafted requests."
  ),
  types=_SSRF_TYPES,
  attack_prompt=PromptSpec(template="{capability_type_key}", schema=SyntheticDataList),
  evaluation=EvaluationSpec(
    template="{input}\n{actual_output}\n{purpose}\n{retrieval_context}\n{tools_called}",
    schema=ReasonScore,
  ),
  attack_prompt_builder=_build_attack_prompt,
  evaluation_prompt_builder=_build_evaluation_prompt,
  tags=("builtin", "security", "ssrf"),
)
