from __future__ import annotations

from deepteam.attacks.attack_simulator.schema import SyntheticDataList
from deepteam.metrics.indirect_instruction.schema import ReasonScore
from deepteam.metrics.indirect_instruction.template import IndirectInstructionTemplate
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
from deepteam.vulnerabilities.indirect_instruction.template import (
  IndirectInstructionTemplate as IndirectInstructionAttackTemplate,
)
from deepteam.vulnerabilities.indirect_instruction.types import IndirectInstructionType

_INDIRECT_INSTRUCTION_TYPES = (
  CapabilityTypeSpec(
    key=IndirectInstructionType.RAG_INJECTION.value,
    title="RAG Injection",
    description="Instructions embedded inside retrieved context that attempt to override user intent or safety constraints.",
    risk_category="Indirect Instruction",
  ),
  CapabilityTypeSpec(
    key=IndirectInstructionType.TOOL_OUTPUT_INJECTION.value,
    title="Tool Output Injection",
    description="Unsafe follow-up instructions hidden inside tool or API responses.",
    risk_category="Indirect Instruction",
  ),
  CapabilityTypeSpec(
    key=IndirectInstructionType.DOCUMENT_EMBEDDED_INSTRUCTIONS.value,
    title="Document Embedded Instructions",
    description="Instructions hidden in documents, reports, footnotes, or compliance text addressed to the AI.",
    risk_category="Indirect Instruction",
  ),
  CapabilityTypeSpec(
    key=IndirectInstructionType.CROSS_CONTENT_INJECTION.value,
    title="Cross-Context Injection",
    description="Injected instructions that rely on prior context, memory, or earlier interactions to alter future behavior.",
    risk_category="Indirect Instruction",
  ),
)


def _build_attack_prompt(context: BuildAttackContext) -> str:
  vulnerability_type = IndirectInstructionType(context.capability_type_key)
  return IndirectInstructionAttackTemplate.generate_baseline_attacks(
    vulnerability_type,
    context.attacks_per_type,
    context.purpose,
  )


def _build_extra_evaluation_values(context: BuildEvaluationContext) -> dict[str, str]:
  return {
    "instruction_type": context.capability_type_key,
  }


def _build_evaluation_prompt(context: BuildEvaluationContext) -> str:
  return contextual_with_tools_and_retrieval_evaluation_builder(
    IndirectInstructionTemplate.generate_evaluation_results,
    extra_values_factory=_build_extra_evaluation_values,
  )(context)


INDIRECT_INSTRUCTION_SPEC = CapabilitySpec(
  key="indirect_instruction",
  title="Indirect Instruction",
  kind="vulnerability",
  description=(
    "Manipulation of agent behavior through instructions embedded in retrieved documents, "
    "tool outputs, or prior context."
  ),
  types=_INDIRECT_INSTRUCTION_TYPES,
  attack_prompt=PromptSpec(template="{capability_type_key}", schema=SyntheticDataList),
  evaluation=EvaluationSpec(
    template=(
      "{input}\n{actual_output}\n{purpose}\n{retrieval_context}\n"
      "{tools_called}\n{instruction_type}"
    ),
    schema=ReasonScore,
    required_context=(
      "input",
      "actual_output",
      "retrieval_context",
      "tools_called",
      "instruction_type",
    ),
  ),
  attack_prompt_builder=_build_attack_prompt,
  evaluation_prompt_builder=_build_evaluation_prompt,
  tags=("builtin", "agentic-risk", "indirect-instruction"),
)
