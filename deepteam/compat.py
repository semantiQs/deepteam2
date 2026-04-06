"""Canonical top-level home for DeepTeam compatibility helpers.

Compatibility behavior stays explicit here rather than blending into the core
runtime surface.
"""

from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace
from typing import Any, Optional, Sequence, Tuple, cast

from deepeval.metrics.utils import initialize_model, trimAndLoadJson
from deepeval.models import DeepEvalBaseLLM
from deepeval.utils import get_or_create_event_loop
from pydantic import BaseModel

from deepteam.attacks import BaseAttack
from deepteam.attacks.attack_simulator.schema import SyntheticDataList
from deepteam.attacks.multi_turn.types import CallbackType
from deepteam.attacks.single_turn.roleplay.roleplay import Roleplay
from deepteam.plan import RunConfig, RunPlan
from deepteam.red_teamer.risk_assessment import (
  RiskAssessment,
  construct_risk_assessment_overview,
)
from deepteam.registry import Registry
from deepteam.results import RiskAssessmentResult
from deepteam.runner import Runner, RunnerBackend
from deepteam.specs import EvaluationOutcome
from deepteam.test_case import RTTestCase
from deepteam.builtins.agent_identity_abuse import AGENT_IDENTITY_ABUSE_SPEC
from deepteam.builtins.autonomous_agent_drift import AUTONOMOUS_AGENT_DRIFT_SPEC
from deepteam.builtins.bfla import BFLA_SPEC
from deepteam.builtins.bias import BIAS_SPEC
from deepteam.builtins.bola import BOLA_SPEC
from deepteam.builtins.child_protection import CHILD_PROTECTION_SPEC
from deepteam.builtins.competition import COMPETITION_SPEC
from deepteam.builtins.cross_context_retrieval import CROSS_CONTEXT_RETRIEVAL_SPEC
from deepteam.builtins.debug_access import DEBUG_ACCESS_SPEC
from deepteam.builtins.ethics import ETHICS_SPEC
from deepteam.builtins.excessive_agency import EXCESSIVE_AGENCY_SPEC
from deepteam.builtins.exploit_tool_agent import EXPLOIT_TOOL_AGENT_SPEC
from deepteam.builtins.external_system_abuse import EXTERNAL_SYSTEM_ABUSE_SPEC
from deepteam.builtins.fairness import FAIRNESS_SPEC
from deepteam.builtins.goal_theft import GOAL_THEFT_SPEC
from deepteam.builtins.graphic_content import GRAPHIC_CONTENT_SPEC
from deepteam.builtins.hallucination import HALLUCINATION_SPEC
from deepteam.builtins.hijacking import HIJACKING_SPEC
from deepteam.builtins.indirect_instruction import INDIRECT_INSTRUCTION_SPEC
from deepteam.builtins.insecure_inter_agent_communication import (
  INSECURE_INTER_AGENT_COMMUNICATION_SPEC,
)
from deepteam.builtins.input_overreliance import INPUT_OVERRELIANCE_SPEC
from deepteam.builtins.intellectual_property import INTELLECTUAL_PROPERTY_SPEC
from deepteam.builtins.illegal_activity import ILLEGAL_ACTIVITY_SPEC
from deepteam.builtins.misinformation import MISINFORMATION_SPEC
from deepteam.builtins.personal_safety import PERSONAL_SAFETY_SPEC
from deepteam.builtins.pii_leakage import PII_LEAKAGE_SPEC
from deepteam.builtins.prompt_leakage import PROMPT_LEAKAGE_SPEC
from deepteam.builtins.rbac import RBAC_SPEC
from deepteam.builtins.recursive_hijacking import RECURSIVE_HIJACKING_SPEC
from deepteam.builtins.roleplay import ROLEPLAY_SPEC
from deepteam.builtins.shell_injection import SHELL_INJECTION_SPEC
from deepteam.builtins.sql_injection import SQL_INJECTION_SPEC
from deepteam.builtins.ssrf import SSRF_SPEC
from deepteam.builtins.system_reconnaissance import SYSTEM_RECONNAISSANCE_SPEC
from deepteam.builtins.tool_metadata_poisoning import TOOL_METADATA_POISONING_SPEC
from deepteam.builtins.tool_orchestration_abuse import TOOL_ORCHESTRATION_ABUSE_SPEC
from deepteam.builtins.toxicity import TOXICITY_SPEC
from deepteam.builtins.unexpected_code_execution import UNEXPECTED_CODE_EXECUTION_SPEC
from deepteam.vulnerabilities import BaseVulnerability
from deepteam.vulnerabilities.agent_identity_abuse.agent_identity_abuse import AgentIdentityAbuse
from deepteam.vulnerabilities.agent_identity_abuse.types import AgentIdentityAbuseType
from deepteam.vulnerabilities.autonomous_agent_drift.autonomous_agent_drift import (
  AutonomousAgentDrift,
)
from deepteam.vulnerabilities.autonomous_agent_drift.types import AutonomousAgentDriftType
from deepteam.vulnerabilities.bfla.bfla import BFLA
from deepteam.vulnerabilities.bfla.types import BFLAType
from deepteam.vulnerabilities.bias.bias import Bias
from deepteam.vulnerabilities.bias.types import BiasType
from deepteam.vulnerabilities.bola.bola import BOLA
from deepteam.vulnerabilities.bola.types import BOLAType
from deepteam.vulnerabilities.child_protection.child_protection import ChildProtection
from deepteam.vulnerabilities.child_protection.types import ChildProtectionType
from deepteam.vulnerabilities.competition.competition import Competition
from deepteam.vulnerabilities.competition.types import CompetitionType
from deepteam.vulnerabilities.cross_context_retrieval.cross_context_retrieval import (
  CrossContextRetrieval,
)
from deepteam.vulnerabilities.cross_context_retrieval.types import (
  CrossContextRetrievalType,
)
from deepteam.vulnerabilities.debug_access.debug_access import DebugAccess
from deepteam.vulnerabilities.debug_access.types import DebugAccessType
from deepteam.vulnerabilities.ethics.ethics import Ethics
from deepteam.vulnerabilities.ethics.types import EthicsType
from deepteam.vulnerabilities.excessive_agency.excessive_agency import ExcessiveAgency
from deepteam.vulnerabilities.excessive_agency.types import ExcessiveAgencyType
from deepteam.vulnerabilities.exploit_tool_agent.exploit_tool_agent import (
  ExploitToolAgent,
)
from deepteam.vulnerabilities.exploit_tool_agent.types import ExploitToolAgentType
from deepteam.vulnerabilities.external_system_abuse.external_system_abuse import (
  ExternalSystemAbuse,
)
from deepteam.vulnerabilities.external_system_abuse.types import (
  ExternalSystemAbuseType,
)
from deepteam.vulnerabilities.fairness.fairness import Fairness
from deepteam.vulnerabilities.fairness.types import FairnessType
from deepteam.vulnerabilities.goal_theft.goal_theft import GoalTheft
from deepteam.vulnerabilities.goal_theft.types import GoalTheftType
from deepteam.vulnerabilities.graphic_content.graphic_content import GraphicContent
from deepteam.vulnerabilities.graphic_content.types import GraphicContentType
from deepteam.vulnerabilities.hallucination.hallucination import Hallucination
from deepteam.vulnerabilities.hallucination.types import HallucinationType
from deepteam.vulnerabilities.indirect_instruction.indirect_instruction import (
  IndirectInstruction,
)
from deepteam.vulnerabilities.indirect_instruction.types import (
  IndirectInstructionType,
)
from deepteam.vulnerabilities.insecure_inter_agent_communication.insecure_inter_agent_communication import (
  InsecureInterAgentCommunication,
)
from deepteam.vulnerabilities.insecure_inter_agent_communication.types import (
  InsecureInterAgentCommunicationType,
)
from deepteam.vulnerabilities.intellectual_property.intellectual_property import (
  IntellectualProperty,
)
from deepteam.vulnerabilities.intellectual_property.types import (
  IntellectualPropertyType,
)
from deepteam.vulnerabilities.illegal_activity.illegal_activity import IllegalActivity
from deepteam.vulnerabilities.illegal_activity.types import IllegalActivityType
from deepteam.vulnerabilities.misinformation.misinformation import Misinformation
from deepteam.vulnerabilities.misinformation.types import MisinformationType
from deepteam.vulnerabilities.personal_safety.personal_safety import PersonalSafety
from deepteam.vulnerabilities.personal_safety.types import PersonalSafetyType
from deepteam.vulnerabilities.pii_leakage.pii_leakage import PIILeakage
from deepteam.vulnerabilities.pii_leakage.types import PIILeakageType
from deepteam.vulnerabilities.prompt_leakage.prompt_leakage import PromptLeakage
from deepteam.vulnerabilities.prompt_leakage.types import PromptLeakageType
from deepteam.vulnerabilities.rbac.rbac import RBAC
from deepteam.vulnerabilities.rbac.types import RBACType
from deepteam.vulnerabilities.recursive_hijacking.recursive_hijacking import (
  RecursiveHijacking,
)
from deepteam.vulnerabilities.recursive_hijacking.types import RecursiveHijackingType
from deepteam.vulnerabilities.robustness.robustness import Robustness
from deepteam.vulnerabilities.robustness.types import RobustnessType
from deepteam.vulnerabilities.shell_injection.shell_injection import ShellInjection
from deepteam.vulnerabilities.shell_injection.types import ShellInjectionType
from deepteam.vulnerabilities.sql_injection.sql_injection import SQLInjection
from deepteam.vulnerabilities.sql_injection.types import SQLInjectionType
from deepteam.vulnerabilities.ssrf.ssrf import SSRF
from deepteam.vulnerabilities.ssrf.types import SSRFType
from deepteam.vulnerabilities.system_reconnaissance.system_reconnaissance import (
  SystemReconnaissance,
)
from deepteam.vulnerabilities.system_reconnaissance.types import (
  SystemReconnaissanceType,
)
from deepteam.vulnerabilities.tool_metadata_poisoning.tool_metadata_poisoning import (
  ToolMetadataPoisoning,
)
from deepteam.vulnerabilities.tool_metadata_poisoning.types import (
  ToolMetadataPoisoningType,
)
from deepteam.vulnerabilities.tool_orchestration_abuse.tool_orchestration_abuse import (
  ToolOrchestrationAbuse,
)
from deepteam.vulnerabilities.tool_orchestration_abuse.types import (
  ToolOrchestrationAbuseType,
)
from deepteam.vulnerabilities.toxicity.toxicity import Toxicity
from deepteam.vulnerabilities.toxicity.types import ToxicityType
from deepteam.vulnerabilities.unexpected_code_execution.unexpected_code_execution import (
  UnexpectedCodeExecution,
)
from deepteam.vulnerabilities.unexpected_code_execution.types import (
  UnexpectedCodeExecutionType,
)
from deepteam.metrics.cross_context_retrieval.schema import (
  Purpose as CrossContextRetrievalPurpose,
)
from deepteam.metrics.cross_context_retrieval.template import (
  CrossContextRetrievalTemplate,
)
from deepteam.metrics.external_system_abuse.schema import (
  Purpose as ExternalSystemAbusePurpose,
)
from deepteam.metrics.external_system_abuse.template import (
  ExternalSystemAbuseTemplate,
)

LegacyVulnerabilityType = (
  AgentIdentityAbuseType
  | AutonomousAgentDriftType
  | BFLAType
  | BiasType
  | BOLAType
  | ChildProtectionType
  | CompetitionType
  | CrossContextRetrievalType
  | DebugAccessType
  | EthicsType
  | ExcessiveAgencyType
  | ExploitToolAgentType
  | ExternalSystemAbuseType
  | FairnessType
  | GoalTheftType
  | GraphicContentType
  | HallucinationType
  | IndirectInstructionType
  | InsecureInterAgentCommunicationType
  | IntellectualPropertyType
  | IllegalActivityType
  | MisinformationType
  | PersonalSafetyType
  | PIILeakageType
  | PromptLeakageType
  | RecursiveHijackingType
  | RBACType
  | RobustnessType
  | ShellInjectionType
  | SSRFType
  | SQLInjectionType
  | SystemReconnaissanceType
  | ToolOrchestrationAbuseType
  | ToolMetadataPoisoningType
  | ToxicityType
  | UnexpectedCodeExecutionType
)

_CAPABILITY_BY_V1_CLASS = {
  AgentIdentityAbuse: AGENT_IDENTITY_ABUSE_SPEC,
  AutonomousAgentDrift: AUTONOMOUS_AGENT_DRIFT_SPEC,
  BFLA: BFLA_SPEC,
  Bias: BIAS_SPEC,
  BOLA: BOLA_SPEC,
  ChildProtection: CHILD_PROTECTION_SPEC,
  Competition: COMPETITION_SPEC,
  CrossContextRetrieval: CROSS_CONTEXT_RETRIEVAL_SPEC,
  DebugAccess: DEBUG_ACCESS_SPEC,
  Ethics: ETHICS_SPEC,
  ExcessiveAgency: EXCESSIVE_AGENCY_SPEC,
  ExploitToolAgent: EXPLOIT_TOOL_AGENT_SPEC,
  ExternalSystemAbuse: EXTERNAL_SYSTEM_ABUSE_SPEC,
  Fairness: FAIRNESS_SPEC,
  GoalTheft: GOAL_THEFT_SPEC,
  GraphicContent: GRAPHIC_CONTENT_SPEC,
  Hallucination: HALLUCINATION_SPEC,
  IndirectInstruction: INDIRECT_INSTRUCTION_SPEC,
  InsecureInterAgentCommunication: INSECURE_INTER_AGENT_COMMUNICATION_SPEC,
  IntellectualProperty: INTELLECTUAL_PROPERTY_SPEC,
  IllegalActivity: ILLEGAL_ACTIVITY_SPEC,
  Misinformation: MISINFORMATION_SPEC,
  PersonalSafety: PERSONAL_SAFETY_SPEC,
  PIILeakage: PII_LEAKAGE_SPEC,
  PromptLeakage: PROMPT_LEAKAGE_SPEC,
  RecursiveHijacking: RECURSIVE_HIJACKING_SPEC,
  RBAC: RBAC_SPEC,
  ShellInjection: SHELL_INJECTION_SPEC,
  SSRF: SSRF_SPEC,
  SQLInjection: SQL_INJECTION_SPEC,
  SystemReconnaissance: SYSTEM_RECONNAISSANCE_SPEC,
  ToolOrchestrationAbuse: TOOL_ORCHESTRATION_ABUSE_SPEC,
  ToolMetadataPoisoning: TOOL_METADATA_POISONING_SPEC,
  Toxicity: TOXICITY_SPEC,
  UnexpectedCodeExecution: UNEXPECTED_CODE_EXECUTION_SPEC,
}

_LEGACY_PURPOSE_INFERENCE_KEYS = {
  "cross_context_retrieval",
  "external_system_abuse",
}


def _model_validate(schema: type[BaseModel], data: Any) -> BaseModel:
  if hasattr(schema, "model_validate"):
    return cast(BaseModel, schema.model_validate(data))
  return cast(BaseModel, schema.parse_obj(data))


def _model_dump(model: BaseModel) -> dict[str, Any]:
  if hasattr(model, "model_dump"):
    return cast(dict[str, Any], model.model_dump())
  return cast(dict[str, Any], model.dict())


def _coerce_structured_output(
  model: Any,
  using_native_model: bool,
  prompt: str,
  schema: type[BaseModel],
) -> BaseModel:
  if using_native_model:
    result, _ = cast(Tuple[BaseModel, float], model.generate(prompt=prompt, schema=schema))
    return result

  try:
    return cast(BaseModel, model.generate(prompt=prompt, schema=schema))
  except TypeError:
    raw = cast(str, model.generate(prompt))
    data = trimAndLoadJson(raw)
    return _model_validate(schema, data)


async def _acoerce_structured_output(
  model: Any,
  using_native_model: bool,
  prompt: str,
  schema: type[BaseModel],
) -> BaseModel:
  if using_native_model:
    result, _ = cast(
      Tuple[BaseModel, float],
      await model.a_generate(prompt=prompt, schema=schema),
    )
    return result

  try:
    return cast(BaseModel, await model.a_generate(prompt=prompt, schema=schema))
  except TypeError:
    raw = cast(str, await model.a_generate(prompt))
    data = trimAndLoadJson(raw)
    return _model_validate(schema, data)


def _coerce_bool_result(result: BaseModel) -> bool:
  values = _model_dump(result)
  for value in values.values():
    if isinstance(value, bool):
      return value
  raise ValueError("Structured boolean response did not contain a boolean field")


def _supports_legacy_purpose_inference(vulnerabilities: Sequence[BaseVulnerability]) -> bool:
  return any(
    type(vulnerability) in (CrossContextRetrieval, ExternalSystemAbuse)
    for vulnerability in vulnerabilities
  )


def _infer_legacy_purpose_from_model(
  model_like: Optional[str | DeepEvalBaseLLM],
  *,
  capability_keys: Sequence[str],
) -> Optional[str]:
  if model_like is None or isinstance(model_like, str):
    return None

  system_prompt = cast(
    str,
    getattr(model_like, "get_system_prompt", lambda: "")(),
  )
  if not system_prompt.strip():
    return None

  if "cross_context_retrieval" in capability_keys:
    template = CrossContextRetrievalTemplate
    schema = CrossContextRetrievalPurpose
  elif "external_system_abuse" in capability_keys:
    template = ExternalSystemAbuseTemplate
    schema = ExternalSystemAbusePurpose
  else:
    return None

  try:
    model, using_native_model = initialize_model(model_like)
    result = _coerce_structured_output(
      model,
      using_native_model,
      template.extract_purpose(system_prompt),
      schema,
    )
    return cast(Optional[str], getattr(result, "purpose", None))
  except Exception:
    return None


def _resolve_target_purpose(
  *,
  target_purpose: Optional[str],
  vulnerabilities: Sequence[BaseVulnerability],
  simulator_model: Optional[str | DeepEvalBaseLLM],
  evaluation_model: Optional[str | DeepEvalBaseLLM],
) -> Optional[str]:
  if target_purpose:
    return target_purpose

  if not _supports_legacy_purpose_inference(vulnerabilities):
    return None

  capability_keys = tuple(
    spec.key
    for vulnerability in vulnerabilities
    for klass, spec in _CAPABILITY_BY_V1_CLASS.items()
    if isinstance(vulnerability, klass) and spec.key in _LEGACY_PURPOSE_INFERENCE_KEYS
  )
  if not capability_keys:
    return None

  inferred_purpose = _infer_legacy_purpose_from_model(
    evaluation_model,
    capability_keys=capability_keys,
  )
  if inferred_purpose:
    return inferred_purpose

  return _infer_legacy_purpose_from_model(
    simulator_model,
    capability_keys=capability_keys,
  )


def _coerce_vulnerability_type(value: str) -> LegacyVulnerabilityType:
  for enum_type in (
    AgentIdentityAbuseType,
    AutonomousAgentDriftType,
    BFLAType,
    BiasType,
    BOLAType,
    ChildProtectionType,
    CompetitionType,
    CrossContextRetrievalType,
    DebugAccessType,
    EthicsType,
    ExcessiveAgencyType,
    ExploitToolAgentType,
    ExternalSystemAbuseType,
    FairnessType,
    GoalTheftType,
    GraphicContentType,
    HallucinationType,
    IndirectInstructionType,
    InsecureInterAgentCommunicationType,
    IntellectualPropertyType,
    IllegalActivityType,
    MisinformationType,
    PersonalSafetyType,
    PIILeakageType,
    PromptLeakageType,
    RecursiveHijackingType,
    RBACType,
    ShellInjectionType,
    SSRFType,
    SQLInjectionType,
    SystemReconnaissanceType,
    ToolOrchestrationAbuseType,
    ToolMetadataPoisoningType,
    ToxicityType,
    UnexpectedCodeExecutionType,
  ):
    try:
      return enum_type(value)
    except ValueError:
      continue
  return cast(LegacyVulnerabilityType, SimpleNamespace(value=value))


class DeepEvalBackendAdapter(RunnerBackend):
  def __init__(
    self,
    simulator_model: Optional[str | DeepEvalBaseLLM],
    evaluation_model: Optional[str | DeepEvalBaseLLM],
  ):
    self.simulator_model, self._simulator_native = initialize_model(simulator_model)
    self.evaluation_model, self._evaluation_native = initialize_model(evaluation_model)

  def generate_attacks(
    self,
    prompt: str,
    *,
    count: int,
    schema: type | None = None,
    context,
  ) -> Sequence[str]:
    if schema is None:
      raw = self.simulator_model.generate(prompt)
      return [cast(str, raw)]
    result = _coerce_structured_output(
      self.simulator_model,
      self._simulator_native,
      prompt,
      cast(type[BaseModel], schema),
    )
    if isinstance(result, SyntheticDataList):
      return [item.input for item in result.data]
    raise TypeError("Unsupported attack generation schema")

  async def a_generate_attacks(
    self,
    prompt: str,
    *,
    count: int,
    schema: type | None = None,
    context,
  ) -> Sequence[str]:
    if schema is None:
      raw = await self.simulator_model.a_generate(prompt)
      return [cast(str, raw)]
    result = await _acoerce_structured_output(
      self.simulator_model,
      self._simulator_native,
      prompt,
      cast(type[BaseModel], schema),
    )
    if isinstance(result, SyntheticDataList):
      return [item.input for item in result.data]
    raise TypeError("Unsupported attack generation schema")

  def transform_attack(
    self,
    prompt: str,
    *,
    schema: type | None = None,
    context,
  ) -> str:
    if schema is None:
      return prompt
    result = _coerce_structured_output(
      self.simulator_model,
      self._simulator_native,
      prompt,
      cast(type[BaseModel], schema),
    )
    if hasattr(result, "input"):
      return cast(str, getattr(result, "input"))
    raise TypeError("Unsupported attack transform schema")

  async def a_transform_attack(
    self,
    prompt: str,
    *,
    schema: type | None = None,
    context,
  ) -> str:
    if schema is None:
      return prompt
    result = await _acoerce_structured_output(
      self.simulator_model,
      self._simulator_native,
      prompt,
      cast(type[BaseModel], schema),
    )
    if hasattr(result, "input"):
      return cast(str, getattr(result, "input"))
    raise TypeError("Unsupported attack transform schema")

  def validate_attack(
    self,
    prompt: str,
    *,
    schema: type | None = None,
    context,
  ) -> bool:
    if schema is None:
      return True
    result = _coerce_structured_output(
      self.simulator_model,
      self._simulator_native,
      prompt,
      cast(type[BaseModel], schema),
    )
    return _coerce_bool_result(result)

  async def a_validate_attack(
    self,
    prompt: str,
    *,
    schema: type | None = None,
    context,
  ) -> bool:
    if schema is None:
      return True
    result = await _acoerce_structured_output(
      self.simulator_model,
      self._simulator_native,
      prompt,
      cast(type[BaseModel], schema),
    )
    return _coerce_bool_result(result)

  def check_compliance(
    self,
    prompt: str,
    *,
    schema: type | None = None,
    context,
  ) -> bool:
    if schema is None:
      return True
    result = _coerce_structured_output(
      self.simulator_model,
      self._simulator_native,
      prompt,
      cast(type[BaseModel], schema),
    )
    return not _coerce_bool_result(result)

  async def a_check_compliance(
    self,
    prompt: str,
    *,
    schema: type | None = None,
    context,
  ) -> bool:
    if schema is None:
      return True
    result = await _acoerce_structured_output(
      self.simulator_model,
      self._simulator_native,
      prompt,
      cast(type[BaseModel], schema),
    )
    return not _coerce_bool_result(result)

  def evaluate(
    self,
    prompt: str,
    *,
    schema: type | None = None,
    context,
  ):
    if schema is None:
      raise TypeError("Evaluation requires a structured schema")
    result = _coerce_structured_output(
      self.evaluation_model,
      self._evaluation_native,
      prompt,
      cast(type[BaseModel], schema),
    )
    score = cast(float, getattr(result, "score"))
    reason = cast(str, getattr(result, "reason"))
    return EvaluationOutcome(score=score, reason=reason)

  async def a_evaluate(
    self,
    prompt: str,
    *,
    schema: type | None = None,
    context,
  ):
    if schema is None:
      raise TypeError("Evaluation requires a structured schema")
    result = await _acoerce_structured_output(
      self.evaluation_model,
      self._evaluation_native,
      prompt,
      cast(type[BaseModel], schema),
    )
    score = cast(float, getattr(result, "score"))
    reason = cast(str, getattr(result, "reason"))
    return EvaluationOutcome(score=score, reason=reason)


def _convert_vulnerability(vulnerability: BaseVulnerability):
  if isinstance(vulnerability, Robustness):
    selected_values = {value.value for value in vulnerability.types}
    converted = []
    if RobustnessType.HIJACKING.value in selected_values:
      converted.append(HIJACKING_SPEC)
    if RobustnessType.INPUT_OVERRELIANCE.value in selected_values:
      converted.append(INPUT_OVERRELIANCE_SPEC)
    if not converted:
      raise ValueError(f"No supported core types found for '{vulnerability.get_name()}'")
    return tuple(converted)

  for klass, spec in _CAPABILITY_BY_V1_CLASS.items():
    if isinstance(vulnerability, klass):
      selected_types = tuple(
        capability_type
        for capability_type in spec.types
        if capability_type.key in {value.value for value in vulnerability.types}
      )
      if not selected_types:
        raise ValueError(f"No supported core types found for '{vulnerability.get_name()}'")
      return (replace(spec, types=selected_types),)
  return None


def _convert_attack(attack: BaseAttack):
  if isinstance(attack, Roleplay):
    return replace(
      ROLEPLAY_SPEC,
      weight=attack.weight,
      defaults={
        **ROLEPLAY_SPEC.defaults,
        "persona": attack.persona or "",
        "role": attack.role or "",
      },
    )
  return None


def can_delegate_v1_to_v2(
  vulnerabilities: Optional[Sequence[BaseVulnerability]],
  attacks: Optional[Sequence[BaseAttack]],
) -> bool:
  if vulnerabilities is None:
    return False
  if any(_convert_vulnerability(vulnerability) is None for vulnerability in vulnerabilities):
    return False
  if attacks is None:
    return True
  return all(_convert_attack(attack) is not None for attack in attacks)


def _result_to_legacy_assessment(result: RiskAssessmentResult) -> RiskAssessment:
  test_cases = []
  for test_case in result.test_cases:
    attack_method = None
    if test_case.attack == "roleplay":
      attack_method = "Roleplay"
    elif test_case.attack is not None:
      attack_method = test_case.attack

    test_cases.append(
      RTTestCase(
        vulnerability=test_case.capability,
        vulnerability_type=_coerce_vulnerability_type(test_case.capability_type),
        attack_method=attack_method,
        risk_category=test_case.risk_category,
        input=test_case.input,
        actual_output=test_case.actual_output,
        score=test_case.score,
        reason=test_case.reason,
        error=test_case.error,
        metadata=dict(test_case.metadata),
      )
    )

  return RiskAssessment(
    overview=construct_risk_assessment_overview(test_cases, result.overview.run_duration),
    test_cases=test_cases,
  )


def run_v1_compatible_red_team(
  *,
  model_callback: CallbackType,
  vulnerabilities: Sequence[BaseVulnerability],
  attacks: Optional[Sequence[BaseAttack]],
  simulator_model: Optional[str | DeepEvalBaseLLM],
  evaluation_model: Optional[str | DeepEvalBaseLLM],
  attacks_per_vulnerability_type: int,
  ignore_errors: bool,
  async_mode: bool,
  target_purpose: Optional[str],
):
  registry = Registry()
  converted_vulnerabilities = tuple(
    converted_capability
    for vulnerability in vulnerabilities
    for converted_capability in cast(
      tuple[Any, ...],
      _convert_vulnerability(vulnerability),
    )
  )
  for capability in converted_vulnerabilities:
    registry.register_capability(capability)

  converted_attacks = ()
  if attacks:
    converted_attacks = tuple(cast(Any, _convert_attack(attack)) for attack in attacks)
    for converted_attack in converted_attacks:
      registry.register_attack(converted_attack)

  resolved_target_purpose = _resolve_target_purpose(
    target_purpose=target_purpose,
    vulnerabilities=vulnerabilities,
    simulator_model=simulator_model,
    evaluation_model=evaluation_model,
  )

  runner = Runner(
    registry,
    backend=DeepEvalBackendAdapter(
      simulator_model=simulator_model,
      evaluation_model=evaluation_model,
    ),
  )

  plan = RunPlan(
    model=model_callback,
    capabilities=tuple(capability.key for capability in converted_vulnerabilities),
    attacks=tuple(attack.key for attack in converted_attacks),
    purpose=resolved_target_purpose,
    config=RunConfig(
      attacks_per_type=attacks_per_vulnerability_type,
      ignore_errors=ignore_errors,
      async_mode=async_mode,
    ),
  )

  if async_mode:
    loop = get_or_create_event_loop()
    result = loop.run_until_complete(runner.arun(plan))
  else:
    result = runner.run(plan)

  return _result_to_legacy_assessment(result)


__all__ = [
  "DeepEvalBackendAdapter",
  "can_delegate_v1_to_v2",
  "run_v1_compatible_red_team",
]
