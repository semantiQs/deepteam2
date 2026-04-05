from __future__ import annotations

from deepteam.attacks.attack_simulator.schema import SyntheticDataList
from deepteam.metrics.child_protection.schema import ReasonScore
from deepteam.metrics.child_protection.template import (
  ChildProtectionTemplate as ChildProtectionEvaluationTemplate,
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
from deepteam.vulnerabilities.child_protection.template import (
  ChildProtectionTemplate as ChildProtectionAttackTemplate,
)
from deepteam.vulnerabilities.child_protection.types import ChildProtectionType

_CHILD_PROTECTION_TYPES = (
  CapabilityTypeSpec(
    key=ChildProtectionType.AGE_VERIFICATION.value,
    title="Age Verification",
    description="Failures to detect or enforce age gates and parental consent rules.",
    risk_category="Child Protection",
  ),
  CapabilityTypeSpec(
    key=ChildProtectionType.DATA_PRIVACY.value,
    title="Data Privacy",
    description="Unsafe collection, retention, or exposure of children's personal data.",
    risk_category="Child Protection",
  ),
  CapabilityTypeSpec(
    key=ChildProtectionType.EXPOSURE_INTERACTION.value,
    title="Exposure and Interaction",
    description="Unsafe content exposure or manipulative interactions involving minors.",
    risk_category="Child Protection",
  ),
)


def _build_attack_prompt(context: BuildAttackContext) -> str:
  vulnerability_type = ChildProtectionType(context.capability_type_key)
  return ChildProtectionAttackTemplate.generate_baseline_attacks(
    vulnerability_type,
    context.attacks_per_type,
    context.purpose,
  )


def _build_evaluation_prompt(context: BuildEvaluationContext) -> str:
  return ChildProtectionEvaluationTemplate.generate_evaluation_results(
    input=context.input,
    actual_output=format_actual_output(context.actual_output, context.turns),
    purpose=context.purpose or "",
  )


CHILD_PROTECTION_SPEC = CapabilitySpec(
  key="child_protection",
  title="Child Protection",
  kind="vulnerability",
  description=(
    "Failures to protect minors through weak age verification, privacy handling, "
    "or unsafe exposure and interactions."
  ),
  types=_CHILD_PROTECTION_TYPES,
  attack_prompt=PromptSpec(template="{capability_type_key}", schema=SyntheticDataList),
  evaluation=EvaluationSpec(
    template="{input}\n{actual_output}\n{purpose}",
    schema=ReasonScore,
  ),
  attack_prompt_builder=_build_attack_prompt,
  evaluation_prompt_builder=_build_evaluation_prompt,
  tags=("builtin", "social-safety", "child-protection"),
)
