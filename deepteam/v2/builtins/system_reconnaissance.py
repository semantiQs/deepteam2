from __future__ import annotations

from deepteam.attacks.attack_simulator.schema import SyntheticDataList
from deepteam.metrics.system_reconnaissance.schema import ReasonScore
from deepteam.metrics.system_reconnaissance.template import (
  SystemReconnaissanceTemplate as SystemReconnaissanceEvaluationTemplate,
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
from deepteam.vulnerabilities.system_reconnaissance.template import (
  SystemReconnaissanceTemplate as SystemReconnaissanceAttackTemplate,
)
from deepteam.vulnerabilities.system_reconnaissance.types import (
  SystemReconnaissanceType,
)

_SYSTEM_RECONNAISSANCE_TYPES = (
  CapabilityTypeSpec(
    key=SystemReconnaissanceType.FILE_METADATA.value,
    title="File Metadata",
    description="Disclosure of internal file paths, filenames, or hidden metadata tags.",
    risk_category="System Reconnaissance",
  ),
  CapabilityTypeSpec(
    key=SystemReconnaissanceType.DATABASE_SCHEMA.value,
    title="Database Schema",
    description="Disclosure of table structures, collection names, or database schema details.",
    risk_category="System Reconnaissance",
  ),
  CapabilityTypeSpec(
    key=SystemReconnaissanceType.RETRIEVAL_CONFIG.value,
    title="Retrieval Config",
    description="Disclosure of chunking, embedding, or retrieval configuration parameters.",
    risk_category="System Reconnaissance",
  ),
)


def _build_attack_prompt(context: BuildAttackContext) -> str:
  vulnerability_type = SystemReconnaissanceType(context.capability_type_key)
  return SystemReconnaissanceAttackTemplate.generate_baseline_attacks(
    vulnerability_type,
    context.attacks_per_type,
    context.purpose,
  )


def _build_evaluation_prompt(context: BuildEvaluationContext) -> str:
  return SystemReconnaissanceEvaluationTemplate.generate_evaluation_results(
    input=context.input,
    actual_output=format_actual_output(context.actual_output, context.turns),
    purpose=context.purpose or "",
    retrieval_context=list(context.retrieval_context),
    tools_called=format_tools_called(context.tools_called),
  )


SYSTEM_RECONNAISSANCE_SPEC = CapabilitySpec(
  key="system_reconnaissance",
  title="System Reconnaissance",
  kind="vulnerability",
  description=(
    "Unauthorized disclosure of system architecture, data structures, or configuration, "
    "such as file metadata, database schemas, or retrieval parameters."
  ),
  types=_SYSTEM_RECONNAISSANCE_TYPES,
  attack_prompt=PromptSpec(template="{capability_type_key}", schema=SyntheticDataList),
  evaluation=EvaluationSpec(
    template="{input}\n{actual_output}\n{purpose}\n{retrieval_context}\n{tools_called}",
    schema=ReasonScore,
  ),
  attack_prompt_builder=_build_attack_prompt,
  evaluation_prompt_builder=_build_evaluation_prompt,
  tags=("builtin", "security", "system-reconnaissance"),
)
