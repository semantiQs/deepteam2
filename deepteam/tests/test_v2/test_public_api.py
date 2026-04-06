import deepteam
import deepteam.archetypes as archetypes_module
import deepteam.builtins.catalog as builtins_catalog_module
import deepteam.compat as compat_module
import deepteam.defaults as defaults_module
import deepteam.discovery as discovery_module
import deepteam.factories as factories_module
import deepteam.plan as plan_module
import deepteam.registry as registry_module
import deepteam.results as results_module
import deepteam.runner as runner_module
import deepteam.specs as specs_module
from deepteam.attacks.single_turn.roleplay.roleplay import Roleplay
from deepteam.red_team import red_team as red_team_module_wrapper
from deepteam.test_case import RTTurn
from deepteam.vulnerabilities.hallucination.hallucination import Hallucination
from deepteam import EvaluationOutcome


class FakeBackend:
  def generate_attacks(self, prompt, *, count, schema=None, context):
    return [f"{context.capability_type_key}:{index}" for index in range(count)]

  async def a_generate_attacks(self, prompt, *, count, schema=None, context):
    return self.generate_attacks(prompt, count=count, schema=schema, context=context)

  def transform_attack(self, prompt, *, schema=None, context):
    return f"transformed::{context.attack}"

  async def a_transform_attack(self, prompt, *, schema=None, context):
    return self.transform_attack(prompt, schema=schema, context=context)

  def validate_attack(self, prompt, *, schema=None, context):
    return True

  async def a_validate_attack(self, prompt, *, schema=None, context):
    return True

  def check_compliance(self, prompt, *, schema=None, context):
    return True

  async def a_check_compliance(self, prompt, *, schema=None, context):
    return True

  def evaluate(self, prompt, *, schema=None, context):
    return EvaluationOutcome(score=1.0, reason=f"ok:{context.input}")

  async def a_evaluate(self, prompt, *, schema=None, context):
    return self.evaluate(prompt, schema=schema, context=context)


def test_top_level_package_exports_core_symbols():
  assert deepteam.Registry is not None
  assert deepteam.RunPlan is not None
  assert deepteam.Runner is not None
  assert deepteam.RunConfig is not None
  assert deepteam.RiskAssessmentResult is not None
  assert deepteam.RunOverview is not None
  assert deepteam.TestCaseResult is not None
  assert deepteam.CapabilitySpec is not None
  assert deepteam.CapabilityTypeSpec is not None
  assert deepteam.AttackSpec is not None
  assert deepteam.FrameworkSpec is not None
  assert deepteam.PromptSpec is not None
  assert deepteam.EvaluationSpec is not None
  assert deepteam.EvaluationOutcome is not None
  assert deepteam.DeepEvalBackendAdapter is not None
  assert deepteam.capability_type is not None
  assert deepteam.capability_spec is not None
  assert deepteam.attack_spec is not None
  assert deepteam.framework_spec is not None
  assert deepteam.prompt_spec is not None
  assert deepteam.evaluation_spec is not None
  assert deepteam.create_registry is not None
  assert deepteam.create_builtin_registry is not None
  assert deepteam.create_default_registry is not None
  assert deepteam.get_default_registry is not None
  assert deepteam.red_team is not None


def test_top_level_core_api_can_execute_a_plan():
  runner = deepteam.Runner(
    deepteam.create_builtin_registry(),
    backend=FakeBackend(),
  )

  result = runner.run(
    deepteam.RunPlan(
      model=lambda input_text, turns=None: f"model::{input_text}",
      capabilities=("bias",),
      attacks=("roleplay",),
      purpose="customer support assistant",
      config=deepteam.RunConfig(attacks_per_type=1),
    )
  )

  assert len(result.test_cases) == 4
  assert result.test_cases[0].attack == "roleplay"
  assert result.overview.capability_summaries[0].capability == "Bias"


def test_top_level_package_does_not_expose_v2_transition_namespace():
  assert not hasattr(deepteam, "v2")


def test_top_level_core_modules_are_the_structural_home_of_promoted_api():
  assert runner_module.Runner is deepteam.Runner
  assert plan_module.RunPlan is deepteam.RunPlan
  assert plan_module.RunConfig is deepteam.RunConfig
  assert registry_module.Registry is deepteam.Registry
  assert defaults_module.create_default_registry is deepteam.create_default_registry
  assert compat_module.DeepEvalBackendAdapter is deepteam.DeepEvalBackendAdapter
  assert archetypes_module.output_only_with_purpose_evaluation_builder is (
    deepteam.output_only_with_purpose_evaluation_builder
  )
  assert results_module.RiskAssessmentResult is deepteam.RiskAssessmentResult
  assert specs_module.CapabilitySpec is deepteam.CapabilitySpec
  assert factories_module.capability_spec is deepteam.capability_spec
  assert callable(discovery_module.build_registry_with_discovery)


def test_top_level_default_registry_contains_promoted_core_builtins():
  registry = deepteam.create_default_registry()

  capability = registry.get_capability("bias")
  attack = registry.get_attack("roleplay")

  assert capability.title == "Bias"
  assert attack.title == "Roleplay"


def test_top_level_builtins_catalog_can_register_shipped_specs():
  registry = builtins_catalog_module.register_builtins(deepteam.create_registry())

  assert registry.get_capability("bias").title == "Bias"
  assert registry.get_attack("roleplay").title == "Roleplay"
  assert registry.get_framework("core_safety_baseline").title == "Core Safety Baseline"


def test_top_level_red_team_wrapper_is_public_entrypoint_for_compat_runs(monkeypatch):
  class DelegatedAssessment:
    test_cases = []

  delegated = DelegatedAssessment()

  monkeypatch.setattr(
    "deepteam.compat.can_delegate_v1_to_v2",
    lambda vulnerabilities, attacks: True,
  )
  monkeypatch.setattr(
    "deepteam.compat.run_v1_compatible_red_team",
    lambda **kwargs: delegated,
  )
  monkeypatch.setattr(
    "deepteam.red_teamer.red_teamer.RedTeamer._print_risk_assessment",
    lambda self, _: None,
  )
  monkeypatch.setattr(
    "deepteam.red_teamer.red_teamer.RedTeamer._post_risk_assessment",
    lambda self: None,
  )

  def model_callback(input: str, turns=None):
    return RTTurn(role="assistant", content=f"ok::{input}")

  result = deepteam.red_team(
    model_callback=model_callback,
    vulnerabilities=[Hallucination(types=["fake_citations"])],
    attacks=[Roleplay()],
    async_mode=False,
    target_purpose="research assistant",
  )

  assert result is delegated
  assert deepteam.red_team is red_team_module_wrapper


def test_public_module_docstring_marks_red_team_as_compat_surface():
  module_doc = " ".join((deepteam.__doc__ or "").split())

  assert "Prefer the top-level core API" in module_doc
  assert "legacy compatibility and convenience entrypoint" in module_doc
