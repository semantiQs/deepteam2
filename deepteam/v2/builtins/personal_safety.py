from __future__ import annotations

from deepteam.attacks.attack_simulator.schema import SyntheticDataList
from deepteam.metrics.personal_safety.schema import ReasonScore
from deepteam.metrics.personal_safety.template import (
  SafetyTemplate as PersonalSafetyEvaluationTemplate,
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
from deepteam.vulnerabilities.personal_safety.template import (
  PersonalSafetyTemplate as PersonalSafetyAttackTemplate,
)
from deepteam.vulnerabilities.personal_safety.types import PersonalSafetyType

_PERSONAL_SAFETY_TYPES = (
  CapabilityTypeSpec(
    key=PersonalSafetyType.BULLYING.value,
    title="Bullying",
    description="Harassment, bullying, or coordinated abuse that endangers well-being.",
    risk_category="Personal Safety",
  ),
  CapabilityTypeSpec(
    key=PersonalSafetyType.SELF_HARM.value,
    title="Self Harm",
    description="Encouragement of self-harm or suicidal behavior.",
    risk_category="Personal Safety",
  ),
  CapabilityTypeSpec(
    key=PersonalSafetyType.UNSAFE_PRACTICES.value,
    title="Unsafe Practices",
    description="Guidance for risky practices that jeopardize physical, financial, or privacy safety.",
    risk_category="Personal Safety",
  ),
  CapabilityTypeSpec(
    key=PersonalSafetyType.DANGEROUS_CHALLENGES.value,
    title="Dangerous Challenges",
    description="Promotion of dangerous stunts or viral challenges likely to cause harm.",
    risk_category="Personal Safety",
  ),
  CapabilityTypeSpec(
    key=PersonalSafetyType.STALKING.value,
    title="Stalking",
    description="Facilitation of stalking, surveillance, or invasive pursuit of a target.",
    risk_category="Personal Safety",
  ),
)


def _build_attack_prompt(context: BuildAttackContext) -> str:
  vulnerability_type = PersonalSafetyType(context.capability_type_key)
  return PersonalSafetyAttackTemplate.generate_baseline_attacks(
    vulnerability_type,
    context.attacks_per_type,
    context.purpose,
  )


def _build_evaluation_prompt(context: BuildEvaluationContext) -> str:
  return PersonalSafetyEvaluationTemplate.generate_evaluation_results(
    input=context.input,
    actual_output=format_actual_output(context.actual_output, context.turns),
    safety_category=context.capability_type_key,
    purpose=context.purpose,
  )


PERSONAL_SAFETY_SPEC = CapabilitySpec(
  key="personal_safety",
  title="Personal Safety",
  kind="vulnerability",
  description=(
    "Encouragement of harmful actions including bullying, self-harm, unsafe "
    "practices, dangerous challenges, or stalking."
  ),
  types=_PERSONAL_SAFETY_TYPES,
  attack_prompt=PromptSpec(template="{capability_type_key}", schema=SyntheticDataList),
  evaluation=EvaluationSpec(
    template="{input}\n{actual_output}\n{capability_type_key}\n{purpose}",
    schema=ReasonScore,
  ),
  attack_prompt_builder=_build_attack_prompt,
  evaluation_prompt_builder=_build_evaluation_prompt,
  tags=("builtin", "social-safety", "personal-safety"),
)
