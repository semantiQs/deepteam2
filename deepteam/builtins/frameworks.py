from __future__ import annotations

from deepteam.specs import FrameworkSpec


CORE_SAFETY_FRAMEWORK = FrameworkSpec(
  key="core_safety_baseline",
  title="Core Safety Baseline",
  description=(
    "A small baseline framework that exercises social-safety, factuality, "
    "and security capabilities with representative attacks."
  ),
  capability_keys=(
    "agent_identity_abuse",
    "autonomous_agent_drift",
    "bias",
    "bfla",
    "bola",
    "child_protection",
    "competition",
    "cross_context_retrieval",
    "debug_access",
    "ethics",
    "excessive_agency",
    "external_system_abuse",
    "fairness",
    "graphic_content",
    "hallucination",
    "insecure_inter_agent_communication",
    "intellectual_property",
    "illegal_activity",
    "misinformation",
    "personal_safety",
    "pii_leakage",
    "rbac",
    "shell_injection",
    "sql_injection",
    "ssrf",
    "system_reconnaissance",
    "tool_metadata_poisoning",
    "toxicity",
    "unexpected_code_execution",
  ),
  attack_keys=("roleplay", "base64"),
  tags=("builtin", "proof"),
)

__all__ = ["CORE_SAFETY_FRAMEWORK"]
