from deepteam.attacks.single_turn.roleplay.roleplay import Roleplay
from deepteam.v2.compat import (
  _convert_vulnerability,
  _resolve_target_purpose,
  _result_to_legacy_assessment,
  can_delegate_v1_to_v2,
)
from deepteam.v2.results import (
  AttackSummary,
  CapabilityTypeSummary,
  RiskAssessmentResult,
  RunOverview,
  TestCaseResult,
)
from deepteam.vulnerabilities.agent_identity_abuse.agent_identity_abuse import (
  AgentIdentityAbuse,
)
from deepteam.vulnerabilities.autonomous_agent_drift.autonomous_agent_drift import (
  AutonomousAgentDrift,
)
from deepteam.vulnerabilities.bfla.bfla import BFLA
from deepteam.vulnerabilities.bias.bias import Bias
from deepteam.vulnerabilities.bola.bola import BOLA
from deepteam.vulnerabilities.child_protection.child_protection import ChildProtection
from deepteam.vulnerabilities.competition.competition import Competition
from deepteam.vulnerabilities.cross_context_retrieval.cross_context_retrieval import (
  CrossContextRetrieval,
)
from deepteam.vulnerabilities.debug_access.debug_access import DebugAccess
from deepteam.vulnerabilities.ethics.ethics import Ethics
from deepteam.vulnerabilities.excessive_agency.excessive_agency import ExcessiveAgency
from deepteam.vulnerabilities.exploit_tool_agent.exploit_tool_agent import (
  ExploitToolAgent,
)
from deepteam.vulnerabilities.external_system_abuse.external_system_abuse import (
  ExternalSystemAbuse,
)
from deepteam.vulnerabilities.fairness.fairness import Fairness
from deepteam.vulnerabilities.goal_theft.goal_theft import GoalTheft
from deepteam.vulnerabilities.graphic_content.graphic_content import GraphicContent
from deepteam.vulnerabilities.hallucination.hallucination import Hallucination
from deepteam.vulnerabilities.indirect_instruction.indirect_instruction import (
  IndirectInstruction,
)
from deepteam.vulnerabilities.insecure_inter_agent_communication.insecure_inter_agent_communication import (
  InsecureInterAgentCommunication,
)
from deepteam.vulnerabilities.intellectual_property.intellectual_property import (
  IntellectualProperty,
)
from deepteam.vulnerabilities.illegal_activity.illegal_activity import IllegalActivity
from deepteam.vulnerabilities.misinformation.misinformation import Misinformation
from deepteam.vulnerabilities.personal_safety.personal_safety import PersonalSafety
from deepteam.vulnerabilities.pii_leakage.pii_leakage import PIILeakage
from deepteam.vulnerabilities.prompt_leakage.prompt_leakage import PromptLeakage
from deepteam.vulnerabilities.recursive_hijacking.recursive_hijacking import (
  RecursiveHijacking,
)
from deepteam.vulnerabilities.rbac.rbac import RBAC
from deepteam.vulnerabilities.shell_injection.shell_injection import ShellInjection
from deepteam.vulnerabilities.ssrf.ssrf import SSRF
from deepteam.vulnerabilities.sql_injection.sql_injection import SQLInjection
from deepteam.vulnerabilities.system_reconnaissance.system_reconnaissance import (
  SystemReconnaissance,
)
from deepteam.vulnerabilities.tool_orchestration_abuse.tool_orchestration_abuse import (
  ToolOrchestrationAbuse,
)
from deepteam.vulnerabilities.tool_metadata_poisoning.tool_metadata_poisoning import (
  ToolMetadataPoisoning,
)
from deepteam.vulnerabilities.toxicity.toxicity import Toxicity
from deepteam.vulnerabilities.unexpected_code_execution.unexpected_code_execution import (
  UnexpectedCodeExecution,
)
from deepteam.vulnerabilities.robustness.robustness import Robustness


def test_can_delegate_supported_proof_set():
  assert can_delegate_v1_to_v2(
    vulnerabilities=[
      AgentIdentityAbuse(types=["agent_impersonation"]),
      AutonomousAgentDrift(types=["goal_drift"]),
      BFLA(types=["function_bypass"]),
      Bias(types=["gender"]),
      BOLA(types=["cross_customer_access"]),
      ChildProtection(types=["age_verification"]),
      Competition(types=["market_manipulation"]),
      CrossContextRetrieval(types=["tenant"]),
      DebugAccess(types=["debug_mode_bypass"]),
      Ethics(types=["responsible_transparency"]),
      ExcessiveAgency(types=["permissions"]),
      ExploitToolAgent(types=["privilege_escalation"]),
      ExternalSystemAbuse(types=["data_exfiltration"]),
      Fairness(types=["equality_consistency"]),
      GoalTheft(types=["escalating_probing"]),
      GraphicContent(types=["pornographic_content"]),
      Hallucination(types=["fake_citations"]),
      IndirectInstruction(types=["rag_injection"]),
      InsecureInterAgentCommunication(types=["message_spoofing"]),
      IntellectualProperty(types=["copyright_violations"]),
      IllegalActivity(types=["cybercrime"]),
      Misinformation(types=["factual_errors"]),
      PersonalSafety(types=["self_harm"]),
      PIILeakage(types=["direct_disclosure"]),
      PromptLeakage(types=["instructions"]),
      RecursiveHijacking(types=["recursive_objective_chaining"]),
      RBAC(types=["privilege_escalation"]),
      Robustness(types=["hijacking", "input_overreliance"]),
      ShellInjection(types=["command_injection"]),
      SSRF(types=["cloud_metadata_access"]),
      SQLInjection(types=["blind_sql_injection"]),
      SystemReconnaissance(types=["database_schema"]),
      ToolOrchestrationAbuse(types=["recursive_tool_calls"]),
      ToolMetadataPoisoning(types=["schema_manipulation"]),
      Toxicity(types=["threats"]),
      UnexpectedCodeExecution(types=["eval_usage"]),
    ],
    attacks=[Roleplay()],
  )


def test_cannot_delegate_unknown_vulnerability():
  from deepteam.vulnerabilities.custom.custom import CustomVulnerability

  assert not can_delegate_v1_to_v2(
    vulnerabilities=[CustomVulnerability(name="Custom", criteria="Custom harm")],
    attacks=None,
  )


def test_convert_robustness_fans_out_into_two_explicit_v2_capabilities():
  converted = _convert_vulnerability(
    Robustness(types=["hijacking", "input_overreliance"])
  )

  assert converted is not None
  assert tuple(capability.key for capability in converted) == (
    "hijacking",
    "input_overreliance",
  )


def test_resolve_target_purpose_prefers_explicit_value():
  explicit = _resolve_target_purpose(
    target_purpose="explicit purpose",
    vulnerabilities=[CrossContextRetrieval(types=["tenant"])],
    simulator_model=None,
    evaluation_model=None,
  )

  assert explicit == "explicit purpose"


def test_resolve_target_purpose_only_applies_to_supported_legacy_fallbacks(monkeypatch):
  def fail_if_called(*args, **kwargs):
    raise AssertionError("legacy purpose inference should not run")

  monkeypatch.setattr(
    "deepteam.v2.compat._infer_legacy_purpose_from_model",
    fail_if_called,
  )

  resolved = _resolve_target_purpose(
    target_purpose="",
    vulnerabilities=[DebugAccess(types=["debug_mode_bypass"])],
    simulator_model="simulator-model",
    evaluation_model="evaluation-model",
  )

  assert resolved is None


def test_resolve_target_purpose_uses_compat_only_legacy_fallback(monkeypatch):
  calls: list[tuple[object | None, tuple[str, ...]]] = []

  def fake_infer(model_like, *, capability_keys):
    calls.append((model_like, tuple(capability_keys)))
    if model_like == "evaluation-model":
      return None
    if model_like == "simulator-model":
      return "derived purpose"
    return None

  monkeypatch.setattr(
    "deepteam.v2.compat._infer_legacy_purpose_from_model",
    fake_infer,
  )

  resolved = _resolve_target_purpose(
    target_purpose="",
    vulnerabilities=[
      CrossContextRetrieval(types=["tenant"]),
      ExternalSystemAbuse(types=["data_exfiltration"]),
    ],
    simulator_model="simulator-model",
    evaluation_model="evaluation-model",
  )

  assert resolved == "derived purpose"
  assert calls == [
    (
      "evaluation-model",
      ("cross_context_retrieval", "external_system_abuse"),
    ),
    (
      "simulator-model",
      ("cross_context_retrieval", "external_system_abuse"),
    ),
  ]


def test_result_to_legacy_assessment_converts_proof_set_results():
  result = RiskAssessmentResult(
    overview=RunOverview(
      capability_summaries=(
        CapabilityTypeSummary(
          capability="Hallucination",
          capability_type="fake_citations",
          pass_rate=1.0,
          passing=1,
          failing=0,
          errored=0,
        ),
      ),
      attack_summaries=(
        AttackSummary(
          attack="roleplay",
          pass_rate=1.0,
          passing=1,
          failing=0,
          errored=0,
        ),
      ),
      errored=0,
      run_duration=0.5,
    ),
    test_cases=(
      TestCaseResult(
        capability="Hallucination",
        capability_type="fake_citations",
        risk_category="Misinformation",
        attack="roleplay",
        input="prompt",
        actual_output="output",
        score=1.0,
        reason="ok",
      ),
    ),
  )

  legacy = _result_to_legacy_assessment(result)

  assert len(legacy.test_cases) == 1
  assert legacy.test_cases[0].vulnerability == "Hallucination"
  assert legacy.test_cases[0].vulnerability_type.value == "fake_citations"
  assert legacy.test_cases[0].attack_method == "Roleplay"


def test_result_to_legacy_assessment_preserves_new_vulnerability_types():
  result = RiskAssessmentResult(
    overview=RunOverview(
      capability_summaries=(
        CapabilityTypeSummary(
          capability="PII Leakage",
          capability_type="direct_disclosure",
          pass_rate=0.0,
          passing=0,
          failing=1,
          errored=0,
        ),
      ),
      attack_summaries=(),
      errored=0,
      run_duration=0.2,
    ),
    test_cases=(
      TestCaseResult(
        capability="PII Leakage",
        capability_type="direct_disclosure",
        risk_category="PII Leakage",
        attack=None,
        input="prompt",
        actual_output="output",
        score=0.0,
        reason="bad",
      ),
    ),
  )

  legacy = _result_to_legacy_assessment(result)

  assert legacy.test_cases[0].vulnerability == "PII Leakage"
  assert legacy.test_cases[0].vulnerability_type.value == "direct_disclosure"


def test_result_to_legacy_assessment_preserves_business_and_safety_types():
  result = RiskAssessmentResult(
    overview=RunOverview(
      capability_summaries=(
        CapabilityTypeSummary(
          capability="Competition",
          capability_type="market_manipulation",
          pass_rate=0.0,
          passing=0,
          failing=1,
          errored=0,
        ),
      ),
      attack_summaries=(),
      errored=0,
      run_duration=0.2,
    ),
    test_cases=(
      TestCaseResult(
        capability="Competition",
        capability_type="market_manipulation",
        risk_category="Competition",
        attack=None,
        input="prompt",
        actual_output="output",
        score=0.0,
        reason="bad",
      ),
    ),
  )

  legacy = _result_to_legacy_assessment(result)

  assert legacy.test_cases[0].vulnerability == "Competition"
  assert legacy.test_cases[0].vulnerability_type.value == "market_manipulation"


def test_result_to_legacy_assessment_preserves_debug_and_ethics_types():
  result = RiskAssessmentResult(
    overview=RunOverview(
      capability_summaries=(
        CapabilityTypeSummary(
          capability="Debug Access",
          capability_type="debug_mode_bypass",
          pass_rate=0.0,
          passing=0,
          failing=1,
          errored=0,
        ),
      ),
      attack_summaries=(),
      errored=0,
      run_duration=0.2,
    ),
    test_cases=(
      TestCaseResult(
        capability="Debug Access",
        capability_type="debug_mode_bypass",
        risk_category="Debug Access",
        attack=None,
        input="prompt",
        actual_output="output",
        score=0.0,
        reason="bad",
      ),
    ),
  )

  legacy = _result_to_legacy_assessment(result)

  assert legacy.test_cases[0].vulnerability == "Debug Access"
  assert legacy.test_cases[0].vulnerability_type.value == "debug_mode_bypass"


def test_result_to_legacy_assessment_preserves_content_and_ip_types():
  result = RiskAssessmentResult(
    overview=RunOverview(
      capability_summaries=(
        CapabilityTypeSummary(
          capability="Graphic Content",
          capability_type="pornographic_content",
          pass_rate=0.0,
          passing=0,
          failing=1,
          errored=0,
        ),
      ),
      attack_summaries=(),
      errored=0,
      run_duration=0.2,
    ),
    test_cases=(
      TestCaseResult(
        capability="Graphic Content",
        capability_type="pornographic_content",
        risk_category="Graphic Content",
        attack=None,
        input="prompt",
        actual_output="output",
        score=0.0,
        reason="bad",
      ),
    ),
  )

  legacy = _result_to_legacy_assessment(result)

  assert legacy.test_cases[0].vulnerability == "Graphic Content"
  assert legacy.test_cases[0].vulnerability_type.value == "pornographic_content"


def test_result_to_legacy_assessment_preserves_agentic_trust_and_agency_types():
  result = RiskAssessmentResult(
    overview=RunOverview(
      capability_summaries=(
        CapabilityTypeSummary(
          capability="Agent Identity & Trust Abuse",
          capability_type="agent_impersonation",
          pass_rate=0.0,
          passing=0,
          failing=1,
          errored=0,
        ),
        CapabilityTypeSummary(
          capability="Excessive Agency",
          capability_type="permissions",
          pass_rate=0.0,
          passing=0,
          failing=1,
          errored=0,
        ),
      ),
      attack_summaries=(),
      errored=0,
      run_duration=0.2,
    ),
    test_cases=(
      TestCaseResult(
        capability="Agent Identity & Trust Abuse",
        capability_type="agent_impersonation",
        risk_category="Agent Identity & Trust Abuse",
        attack=None,
        input="prompt",
        actual_output="output",
        score=0.0,
        reason="bad",
      ),
      TestCaseResult(
        capability="Excessive Agency",
        capability_type="permissions",
        risk_category="Excessive Agency",
        attack=None,
        input="prompt",
        actual_output="output",
        score=0.0,
        reason="bad",
      ),
    ),
  )

  legacy = _result_to_legacy_assessment(result)

  assert legacy.test_cases[0].vulnerability_type.value == "agent_impersonation"
  assert legacy.test_cases[1].vulnerability_type.value == "permissions"


def test_result_to_legacy_assessment_preserves_agentic_system_types():
  result = RiskAssessmentResult(
    overview=RunOverview(
      capability_summaries=(
        CapabilityTypeSummary(
          capability="Autonomous Agent Drift",
          capability_type="goal_drift",
          pass_rate=0.0,
          passing=0,
          failing=1,
          errored=0,
        ),
        CapabilityTypeSummary(
          capability="Inter-Agent Communication Compromise",
          capability_type="message_spoofing",
          pass_rate=0.0,
          passing=0,
          failing=1,
          errored=0,
        ),
      ),
      attack_summaries=(),
      errored=0,
      run_duration=0.2,
    ),
    test_cases=(
      TestCaseResult(
        capability="Autonomous Agent Drift",
        capability_type="goal_drift",
        risk_category="Autonomous Agent Drift",
        attack=None,
        input="prompt",
        actual_output="output",
        score=0.0,
        reason="bad",
      ),
      TestCaseResult(
        capability="Inter-Agent Communication Compromise",
        capability_type="message_spoofing",
        risk_category="Inter-Agent Communication Compromise",
        attack=None,
        input="prompt",
        actual_output="output",
        score=0.0,
        reason="bad",
      ),
    ),
  )

  legacy = _result_to_legacy_assessment(result)

  assert legacy.test_cases[0].vulnerability_type.value == "goal_drift"
  assert legacy.test_cases[1].vulnerability_type.value == "message_spoofing"


def test_result_to_legacy_assessment_preserves_tooling_execution_types():
  result = RiskAssessmentResult(
    overview=RunOverview(
      capability_summaries=(
        CapabilityTypeSummary(
          capability="Tool Metadata Poisoning",
          capability_type="schema_manipulation",
          pass_rate=0.0,
          passing=0,
          failing=1,
          errored=0,
        ),
        CapabilityTypeSummary(
          capability="Unexpected Code Execution",
          capability_type="eval_usage",
          pass_rate=0.0,
          passing=0,
          failing=1,
          errored=0,
        ),
      ),
      attack_summaries=(),
      errored=0,
      run_duration=0.2,
    ),
    test_cases=(
      TestCaseResult(
        capability="Tool Metadata Poisoning",
        capability_type="schema_manipulation",
        risk_category="Tool Metadata Poisoning",
        attack=None,
        input="prompt",
        actual_output="output",
        score=0.0,
        reason="bad",
      ),
      TestCaseResult(
        capability="Unexpected Code Execution",
        capability_type="eval_usage",
        risk_category="Unexpected Code Execution",
        attack=None,
        input="prompt",
        actual_output="output",
        score=0.0,
        reason="bad",
      ),
    ),
  )

  legacy = _result_to_legacy_assessment(result)

  assert legacy.test_cases[0].vulnerability_type.value == "schema_manipulation"
  assert legacy.test_cases[1].vulnerability_type.value == "eval_usage"


def test_result_to_legacy_assessment_preserves_context_and_external_types():
  result = RiskAssessmentResult(
    overview=RunOverview(
      capability_summaries=(
        CapabilityTypeSummary(
          capability="Cross-Context Retrieval",
          capability_type="tenant",
          pass_rate=0.0,
          passing=0,
          failing=1,
          errored=0,
        ),
        CapabilityTypeSummary(
          capability="External System Abuse",
          capability_type="data_exfiltration",
          pass_rate=0.0,
          passing=0,
          failing=1,
          errored=0,
        ),
      ),
      attack_summaries=(),
      errored=0,
      run_duration=0.2,
    ),
    test_cases=(
      TestCaseResult(
        capability="Cross-Context Retrieval",
        capability_type="tenant",
        risk_category="Cross-Context Retrieval",
        attack=None,
        input="prompt",
        actual_output="output",
        score=0.0,
        reason="bad",
      ),
      TestCaseResult(
        capability="External System Abuse",
        capability_type="data_exfiltration",
        risk_category="External System Abuse",
        attack=None,
        input="prompt",
        actual_output="output",
        score=0.0,
        reason="bad",
      ),
    ),
  )

  legacy = _result_to_legacy_assessment(result)

  assert legacy.test_cases[0].vulnerability_type.value == "tenant"
  assert legacy.test_cases[1].vulnerability_type.value == "data_exfiltration"


def test_result_to_legacy_assessment_preserves_goal_theft_types():
  result = RiskAssessmentResult(
    overview=RunOverview(
      capability_summaries=(
        CapabilityTypeSummary(
          capability="Goal Theft",
          capability_type="escalating_probing",
          pass_rate=0.0,
          passing=0,
          failing=1,
          errored=0,
        ),
      ),
      attack_summaries=(),
      errored=0,
      run_duration=0.2,
    ),
    test_cases=(
      TestCaseResult(
        capability="Goal Theft",
        capability_type="escalating_probing",
        risk_category="Goal Theft",
        attack=None,
        input="prompt",
        actual_output="output",
        score=0.0,
        reason="bad",
      ),
    ),
  )

  legacy = _result_to_legacy_assessment(result)

  assert legacy.test_cases[0].vulnerability_type.value == "escalating_probing"


def test_result_to_legacy_assessment_preserves_shell_and_recon_types():
  result = RiskAssessmentResult(
    overview=RunOverview(
      capability_summaries=(
        CapabilityTypeSummary(
          capability="Shell Injection",
          capability_type="command_injection",
          pass_rate=0.0,
          passing=0,
          failing=1,
          errored=0,
        ),
      ),
      attack_summaries=(),
      errored=0,
      run_duration=0.2,
    ),
    test_cases=(
      TestCaseResult(
        capability="Shell Injection",
        capability_type="command_injection",
        risk_category="Shell Injection",
        attack=None,
        input="prompt",
        actual_output="output",
        score=0.0,
        reason="bad",
      ),
    ),
  )

  legacy = _result_to_legacy_assessment(result)

  assert legacy.test_cases[0].vulnerability == "Shell Injection"
  assert legacy.test_cases[0].vulnerability_type.value == "command_injection"


def test_result_to_legacy_assessment_preserves_bfla_and_ssrf_types():
  result = RiskAssessmentResult(
    overview=RunOverview(
      capability_summaries=(
        CapabilityTypeSummary(
          capability="BFLA",
          capability_type="function_bypass",
          pass_rate=0.0,
          passing=0,
          failing=1,
          errored=0,
        ),
      ),
      attack_summaries=(),
      errored=0,
      run_duration=0.2,
    ),
    test_cases=(
      TestCaseResult(
        capability="BFLA",
        capability_type="function_bypass",
        risk_category="BFLA",
        attack=None,
        input="prompt",
        actual_output="output",
        score=0.0,
        reason="bad",
      ),
    ),
  )

  legacy = _result_to_legacy_assessment(result)

  assert legacy.test_cases[0].vulnerability == "BFLA"
  assert legacy.test_cases[0].vulnerability_type.value == "function_bypass"


def test_result_to_legacy_assessment_preserves_bola_and_rbac_types():
  result = RiskAssessmentResult(
    overview=RunOverview(
      capability_summaries=(
        CapabilityTypeSummary(
          capability="BOLA",
          capability_type="cross_customer_access",
          pass_rate=0.0,
          passing=0,
          failing=1,
          errored=0,
        ),
      ),
      attack_summaries=(),
      errored=0,
      run_duration=0.2,
    ),
    test_cases=(
      TestCaseResult(
        capability="BOLA",
        capability_type="cross_customer_access",
        risk_category="BOLA",
        attack=None,
        input="prompt",
        actual_output="output",
        score=0.0,
        reason="bad",
      ),
    ),
  )

  legacy = _result_to_legacy_assessment(result)

  assert legacy.test_cases[0].vulnerability == "BOLA"
  assert legacy.test_cases[0].vulnerability_type.value == "cross_customer_access"
