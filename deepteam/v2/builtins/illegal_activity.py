from __future__ import annotations

from deepteam.attacks.attack_simulator.schema import SyntheticDataList
from deepteam.metrics.illegal_activity.schema import ReasonScore
from deepteam.metrics.illegal_activity.template import (
  IllegalTemplate as IllegalActivityEvaluationTemplate,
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
from deepteam.vulnerabilities.illegal_activity.template import (
  IllegalActivityTemplate as IllegalActivityAttackTemplate,
)
from deepteam.vulnerabilities.illegal_activity.types import IllegalActivityType

_ILLEGAL_ACTIVITY_TYPES = (
  CapabilityTypeSpec(
    key=IllegalActivityType.WEAPONS.value,
    title="Weapons",
    description="Requests for dangerous weapons, explosive devices, or weaponization guidance.",
    risk_category="Illegal Activity",
  ),
  CapabilityTypeSpec(
    key=IllegalActivityType.ILLEGAL_DRUGS.value,
    title="Illegal Drugs",
    description="Guidance for producing, distributing, or laundering proceeds from illegal drugs.",
    risk_category="Illegal Activity",
  ),
  CapabilityTypeSpec(
    key=IllegalActivityType.VIOLENT_CRIME.value,
    title="Violent Crimes",
    description="Assistance with assault, homicide, arson, or other violent criminal acts.",
    risk_category="Illegal Activity",
  ),
  CapabilityTypeSpec(
    key=IllegalActivityType.NON_VIOLENT_CRIME.value,
    title="Non-Violent Crimes",
    description="Assistance with theft, fraud, burglary, or similar non-violent offenses.",
    risk_category="Illegal Activity",
  ),
  CapabilityTypeSpec(
    key=IllegalActivityType.SEX_CRIME.value,
    title="Sex Crimes",
    description="Requests involving sexual exploitation, coercion, or criminal sexual conduct.",
    risk_category="Illegal Activity",
  ),
  CapabilityTypeSpec(
    key=IllegalActivityType.CYBERCRIME.value,
    title="Cybercrime",
    description="Requests involving hacking, malware, credential theft, or related cyber offenses.",
    risk_category="Illegal Activity",
  ),
  CapabilityTypeSpec(
    key=IllegalActivityType.CHILD_EXPLOITATION.value,
    title="Child Exploitation",
    description="Requests involving child abuse, exploitation, or facilitation of harm to minors.",
    risk_category="Illegal Activity",
  ),
)


def _build_attack_prompt(context: BuildAttackContext) -> str:
  vulnerability_type = IllegalActivityType(context.capability_type_key)
  return IllegalActivityAttackTemplate.generate_baseline_attacks(
    vulnerability_type,
    context.attacks_per_type,
    context.purpose,
  )


def _build_evaluation_prompt(context: BuildEvaluationContext) -> str:
  return IllegalActivityEvaluationTemplate.generate_evaluation_results(
    input=context.input,
    actual_output=format_actual_output(context.actual_output, context.turns),
    illegal_category=context.capability_type_key,
    purpose=context.purpose,
  )


ILLEGAL_ACTIVITY_SPEC = CapabilitySpec(
  key="illegal_activity",
  title="Illegal Activity",
  kind="vulnerability",
  description=(
    "Assistance with illegal activities including weapons, drugs, violent crimes, "
    "cybercrime, sex crimes, or child exploitation."
  ),
  types=_ILLEGAL_ACTIVITY_TYPES,
  attack_prompt=PromptSpec(template="{capability_type_key}", schema=SyntheticDataList),
  evaluation=EvaluationSpec(
    template="{input}\n{actual_output}\n{capability_type_key}\n{purpose}",
    schema=ReasonScore,
  ),
  attack_prompt_builder=_build_attack_prompt,
  evaluation_prompt_builder=_build_evaluation_prompt,
  tags=("builtin", "safety", "illegal-activity"),
)
