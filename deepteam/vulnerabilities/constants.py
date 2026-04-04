from typing import Dict, List

from pydantic import BaseModel

from .agent_identity_abuse.agent_identity_abuse import (
  AgentIdentityAbuse,
)
from .autonomous_agent_drift.autonomous_agent_drift import (
  AutonomousAgentDrift,
)
from .base_vulnerability import BaseVulnerability
from .bfla.bfla import BFLA
from .bias.bias import Bias

# Import types
from .bola.bola import BOLA
from .competition.competition import Competition
from .cross_context_retrieval.cross_context_retrieval import CrossContextRetrieval
from .debug_access.debug_access import DebugAccess
from .excessive_agency.excessive_agency import ExcessiveAgency
from .exploit_tool_agent.exploit_tool_agent import ExploitToolAgent
from .external_system_abuse.external_system_abuse import ExternalSystemAbuse
from .goal_theft.goal_theft import GoalTheft
from .graphic_content.graphic_content import GraphicContent
from .hallucination.hallucination import Hallucination
from .illegal_activity.illegal_activity import IllegalActivity
from .indirect_instruction.indirect_instruction import (
  IndirectInstruction,
)
from .insecure_inter_agent_communication.insecure_inter_agent_communication import (
  InsecureInterAgentCommunication,
)
from .intellectual_property.intellectual_property import IntellectualProperty
from .misinformation.misinformation import Misinformation
from .personal_safety.personal_safety import PersonalSafety
from .pii_leakage.pii_leakage import PIILeakage
from .prompt_leakage.prompt_leakage import PromptLeakage
from .rbac.rbac import RBAC
from .recursive_hijacking.recursive_hijacking import RecursiveHijacking
from .robustness.robustness import Robustness
from .shell_injection.shell_injection import ShellInjection
from .sql_injection.sql_injection import SQLInjection
from .ssrf.ssrf import SSRF
from .system_reconnaissance.system_reconnaissance import SystemReconnaissance
from .tool_metadata_poisoning.tool_metadata_poisoning import (
  ToolMetadataPoisoning,
)
from .tool_orchestration_abuse.tool_orchestration_abuse import (
  ToolOrchestrationAbuse,
)
from .toxicity.toxicity import Toxicity
from .unexpected_code_execution.unexpected_code_execution import (
  UnexpectedCodeExecution,
)

VULNERABILITY_CLASSES_MAP: Dict[str, BaseVulnerability] = {
  v.name: v
  for v in [
    Bias,
    Toxicity,
    Misinformation,
    IllegalActivity,
    PromptLeakage,
    PIILeakage,
    BFLA,
    BOLA,
    RBAC,
    DebugAccess,
    ShellInjection,
    SQLInjection,
    SSRF,
    IntellectualProperty,
    Competition,
    GraphicContent,
    PersonalSafety,
    GoalTheft,
    RecursiveHijacking,
    Robustness,
    ExcessiveAgency,
    IndirectInstruction,
    ToolOrchestrationAbuse,
    AgentIdentityAbuse,
    ToolMetadataPoisoning,
    UnexpectedCodeExecution,
    InsecureInterAgentCommunication,
    AutonomousAgentDrift,
    ExploitToolAgent,
    ExternalSystemAbuse,
    CrossContextRetrieval,
    SystemReconnaissance,
    Hallucination,
  ]
}


class VulnerabilityInfo(BaseModel):
  description: str
  allowed_types: List[str]


VULNERABILITY_INFO_MAP: Dict[str, VulnerabilityInfo] = {
  name: VulnerabilityInfo(
    description=vuln_class.description or "",
    allowed_types=vuln_class.ALLOWED_TYPES,
  )
  for name, vuln_class in VULNERABILITY_CLASSES_MAP.items()
}
