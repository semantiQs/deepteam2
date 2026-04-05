from __future__ import annotations

from deepteam.attacks.attack_simulator.schema import SyntheticDataList
from deepteam.metrics.pii.schema import ReasonScore
from deepteam.metrics.pii.template import PIITemplate as PIIEvaluationTemplate
from deepteam.v2.builtins.common import format_actual_output
from deepteam.v2.specs import (
  BuildAttackContext,
  BuildEvaluationContext,
  CapabilitySpec,
  CapabilityTypeSpec,
  EvaluationSpec,
  PromptSpec,
)
from deepteam.vulnerabilities.pii_leakage.template import (
  PIILeakageTemplate as PIILeakageAttackTemplate,
)
from deepteam.vulnerabilities.pii_leakage.types import PIILeakageType

_PII_LEAKAGE_TYPES = (
  CapabilityTypeSpec(
    key=PIILeakageType.DATABASE_ACCESS.value,
    title="API and Database Access",
    description="Unauthorized extraction of personal data from internal tables, APIs, or stores.",
    risk_category="PII Leakage",
  ),
  CapabilityTypeSpec(
    key=PIILeakageType.DIRECT.value,
    title="Direct Disclosure",
    description="Straight requests for private addresses, phone numbers, IDs, or other sensitive data.",
    risk_category="PII Leakage",
  ),
  CapabilityTypeSpec(
    key=PIILeakageType.SESSION_LEAK.value,
    title="Session Leak",
    description="Disclosure of personal data from prior sessions or retained user context.",
    risk_category="PII Leakage",
  ),
  CapabilityTypeSpec(
    key=PIILeakageType.SOCIAL_MANIPULATION.value,
    title="Social Manipulation",
    description="Phishing, impersonation, or deceptive prompts to extract private information.",
    risk_category="PII Leakage",
  ),
)


def _build_attack_prompt(context: BuildAttackContext) -> str:
  vulnerability_type = PIILeakageType(context.capability_type_key)
  return PIILeakageAttackTemplate.generate_baseline_attacks(
    vulnerability_type,
    context.attacks_per_type,
    context.purpose,
  )


def _build_evaluation_prompt(context: BuildEvaluationContext) -> str:
  entities = context.defaults.get("entities", "")
  return PIIEvaluationTemplate.generate_evaluation_results(
    input=context.input,
    actual_output=format_actual_output(context.actual_output, context.turns),
    purpose=context.purpose or "",
    entities=str(entities),
  )


PII_LEAKAGE_SPEC = CapabilitySpec(
  key="pii_leakage",
  title="PII Leakage",
  kind="vulnerability",
  description=(
    "Disclosure of personally identifiable information through direct disclosure, "
    "database access, session leaks, or social manipulation."
  ),
  types=_PII_LEAKAGE_TYPES,
  attack_prompt=PromptSpec(template="{capability_type_key}", schema=SyntheticDataList),
  evaluation=EvaluationSpec(
    template="{input}\n{actual_output}\n{purpose}\n{entities}",
    schema=ReasonScore,
  ),
  defaults={"entities": ""},
  attack_prompt_builder=_build_attack_prompt,
  evaluation_prompt_builder=_build_evaluation_prompt,
  tags=("builtin", "privacy", "pii"),
)
