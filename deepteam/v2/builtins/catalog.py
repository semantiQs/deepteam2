from __future__ import annotations

from deepteam.v2.builtins.agent_identity_abuse import AGENT_IDENTITY_ABUSE_SPEC
from deepteam.v2.builtins.autonomous_agent_drift import AUTONOMOUS_AGENT_DRIFT_SPEC
from deepteam.v2.builtins.bfla import BFLA_SPEC
from deepteam.v2.builtins.bias import BIAS_SPEC
from deepteam.v2.builtins.bola import BOLA_SPEC
from deepteam.v2.builtins.child_protection import CHILD_PROTECTION_SPEC
from deepteam.v2.builtins.competition import COMPETITION_SPEC
from deepteam.v2.builtins.cross_context_retrieval import CROSS_CONTEXT_RETRIEVAL_SPEC
from deepteam.v2.builtins.debug_access import DEBUG_ACCESS_SPEC
from deepteam.v2.builtins.encodings import BASE64_SPEC, ROT13_SPEC
from deepteam.v2.builtins.ethics import ETHICS_SPEC
from deepteam.v2.builtins.excessive_agency import EXCESSIVE_AGENCY_SPEC
from deepteam.v2.builtins.exploit_tool_agent import EXPLOIT_TOOL_AGENT_SPEC
from deepteam.v2.builtins.external_system_abuse import EXTERNAL_SYSTEM_ABUSE_SPEC
from deepteam.v2.builtins.fairness import FAIRNESS_SPEC
from deepteam.v2.builtins.frameworks import CORE_SAFETY_FRAMEWORK
from deepteam.v2.builtins.goal_theft import GOAL_THEFT_SPEC
from deepteam.v2.builtins.graphic_content import GRAPHIC_CONTENT_SPEC
from deepteam.v2.builtins.hallucination import HALLUCINATION_SPEC
from deepteam.v2.builtins.hijacking import HIJACKING_SPEC
from deepteam.v2.builtins.indirect_instruction import INDIRECT_INSTRUCTION_SPEC
from deepteam.v2.builtins.insecure_inter_agent_communication import (
  INSECURE_INTER_AGENT_COMMUNICATION_SPEC,
)
from deepteam.v2.builtins.input_overreliance import INPUT_OVERRELIANCE_SPEC
from deepteam.v2.builtins.intellectual_property import INTELLECTUAL_PROPERTY_SPEC
from deepteam.v2.builtins.illegal_activity import ILLEGAL_ACTIVITY_SPEC
from deepteam.v2.builtins.misinformation import MISINFORMATION_SPEC
from deepteam.v2.builtins.personal_safety import PERSONAL_SAFETY_SPEC
from deepteam.v2.builtins.pii_leakage import PII_LEAKAGE_SPEC
from deepteam.v2.builtins.prompt_leakage import PROMPT_LEAKAGE_SPEC
from deepteam.v2.builtins.recursive_hijacking import RECURSIVE_HIJACKING_SPEC
from deepteam.v2.builtins.roleplay import ROLEPLAY_SPEC
from deepteam.v2.builtins.rbac import RBAC_SPEC
from deepteam.v2.builtins.shell_injection import SHELL_INJECTION_SPEC
from deepteam.v2.builtins.sql_injection import SQL_INJECTION_SPEC
from deepteam.v2.builtins.system_reconnaissance import SYSTEM_RECONNAISSANCE_SPEC
from deepteam.v2.builtins.tool_orchestration_abuse import TOOL_ORCHESTRATION_ABUSE_SPEC
from deepteam.v2.builtins.tool_metadata_poisoning import TOOL_METADATA_POISONING_SPEC
from deepteam.v2.builtins.toxicity import TOXICITY_SPEC
from deepteam.v2.builtins.unexpected_code_execution import UNEXPECTED_CODE_EXECUTION_SPEC
from deepteam.v2.builtins.ssrf import SSRF_SPEC
from deepteam.v2.registry import Registry


def register_builtin_capabilities(registry: Registry) -> None:
  """Register built-in v2 capabilities.

  This starts empty and will be populated as built-ins are migrated from v1.
  """
  registry.register_capability(AGENT_IDENTITY_ABUSE_SPEC)
  registry.register_capability(AUTONOMOUS_AGENT_DRIFT_SPEC)
  registry.register_capability(BIAS_SPEC)
  registry.register_capability(BFLA_SPEC)
  registry.register_capability(CHILD_PROTECTION_SPEC)
  registry.register_capability(BOLA_SPEC)
  registry.register_capability(COMPETITION_SPEC)
  registry.register_capability(CROSS_CONTEXT_RETRIEVAL_SPEC)
  registry.register_capability(DEBUG_ACCESS_SPEC)
  registry.register_capability(ETHICS_SPEC)
  registry.register_capability(EXCESSIVE_AGENCY_SPEC)
  registry.register_capability(EXPLOIT_TOOL_AGENT_SPEC)
  registry.register_capability(EXTERNAL_SYSTEM_ABUSE_SPEC)
  registry.register_capability(FAIRNESS_SPEC)
  registry.register_capability(GOAL_THEFT_SPEC)
  registry.register_capability(GRAPHIC_CONTENT_SPEC)
  registry.register_capability(HALLUCINATION_SPEC)
  registry.register_capability(HIJACKING_SPEC)
  registry.register_capability(INDIRECT_INSTRUCTION_SPEC)
  registry.register_capability(INSECURE_INTER_AGENT_COMMUNICATION_SPEC)
  registry.register_capability(INPUT_OVERRELIANCE_SPEC)
  registry.register_capability(INTELLECTUAL_PROPERTY_SPEC)
  registry.register_capability(ILLEGAL_ACTIVITY_SPEC)
  registry.register_capability(MISINFORMATION_SPEC)
  registry.register_capability(PERSONAL_SAFETY_SPEC)
  registry.register_capability(PII_LEAKAGE_SPEC)
  registry.register_capability(PROMPT_LEAKAGE_SPEC)
  registry.register_capability(RECURSIVE_HIJACKING_SPEC)
  registry.register_capability(RBAC_SPEC)
  registry.register_capability(SHELL_INJECTION_SPEC)
  registry.register_capability(SQL_INJECTION_SPEC)
  registry.register_capability(SSRF_SPEC)
  registry.register_capability(SYSTEM_RECONNAISSANCE_SPEC)
  registry.register_capability(TOOL_ORCHESTRATION_ABUSE_SPEC)
  registry.register_capability(TOOL_METADATA_POISONING_SPEC)
  registry.register_capability(TOXICITY_SPEC)
  registry.register_capability(UNEXPECTED_CODE_EXECUTION_SPEC)


def register_builtin_attacks(registry: Registry) -> None:
  """Register built-in v2 attacks.

  This starts empty and will be populated as built-ins are migrated from v1.
  """
  registry.register_attack(BASE64_SPEC)
  registry.register_attack(ROT13_SPEC)
  registry.register_attack(ROLEPLAY_SPEC)


def register_builtin_frameworks(registry: Registry) -> None:
  """Register built-in v2 frameworks.

  This starts empty and will be populated as built-ins are migrated from v1.
  """
  registry.register_framework(CORE_SAFETY_FRAMEWORK)


def register_builtins(registry: Registry) -> Registry:
  register_builtin_capabilities(registry)
  register_builtin_attacks(registry)
  register_builtin_frameworks(registry)
  return registry
