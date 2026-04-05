from deepteam.v2 import RunPlan, Runner, create_builtin_registry


def test_runner_resolves_builtin_framework():
  registry = create_builtin_registry()
  runner = Runner(registry)
  resolved = runner.resolve_plan(
    RunPlan(
      model="model",
      framework="core_safety_baseline",
    )
  )

  assert resolved.framework is not None
  assert resolved.framework.key == "core_safety_baseline"
  assert tuple(capability.key for capability in resolved.capabilities) == (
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
  )
  assert tuple(attack.key for attack in resolved.attacks) == ("roleplay", "base64")
