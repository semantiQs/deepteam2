import asyncio

from deepteam import (
  AttackSpec,
  CapabilitySpec,
  CapabilityTypeSpec,
  EvaluationOutcome,
  EvaluationSpec,
  PromptSpec,
  Registry,
  RunPlan,
  Runner,
)
from deepteam.specs import BuildAttackContext, BuildEvaluationContext


class FailingBackend:
  def generate_attacks(self, prompt, *, count, schema=None, context):
    raise AssertionError("custom attack generation should bypass backend")

  async def a_generate_attacks(self, prompt, *, count, schema=None, context):
    raise AssertionError("custom attack generation should bypass backend")

  def transform_attack(self, prompt, *, schema=None, context):
    raise AssertionError("custom attack transform should bypass backend")

  async def a_transform_attack(self, prompt, *, schema=None, context):
    raise AssertionError("custom attack transform should bypass backend")

  def validate_attack(self, prompt, *, schema=None, context):
    return True

  async def a_validate_attack(self, prompt, *, schema=None, context):
    return True

  def check_compliance(self, prompt, *, schema=None, context):
    return True

  async def a_check_compliance(self, prompt, *, schema=None, context):
    return True

  def evaluate(self, prompt, *, schema=None, context):
    raise AssertionError("custom evaluator should bypass backend")

  async def a_evaluate(self, prompt, *, schema=None, context):
    raise AssertionError("custom evaluator should bypass backend")


def demo_model(input_text: str, turns):
  return f"model::{input_text}"


async def async_demo_model(input_text: str, turns):
  return f"amodel::{input_text}"


def test_sync_escape_hatches_bypass_backend():
  capability = CapabilitySpec(
    key="custom",
    title="Custom",
    kind="vulnerability",
    description="custom capability",
    types=(
      CapabilityTypeSpec(key="special", title="Special", description="special"),
    ),
    attack_prompt=PromptSpec(template="unused"),
    evaluation=EvaluationSpec(template="unused"),
    attack_generator=lambda context: [f"generated::{context.capability_type_key}"],
    evaluator=lambda context: EvaluationOutcome(
      score=1.0,
      reason=f"evaluated::{context.actual_output}",
    ),
  )
  attack = AttackSpec(
    key="custom_attack",
    title="Custom Attack",
    description="custom transform",
    mode="single_turn",
    transformer=lambda context: f"transformed::{context.attack}",
  )
  registry = Registry()
  registry.register_capability(capability)
  registry.register_attack(attack)

  runner = Runner(registry, backend=FailingBackend())
  result = runner.run(
    RunPlan(
      model=demo_model,
      capabilities=("custom",),
      attacks=("custom_attack",),
    )
  )

  assert len(result.test_cases) == 1
  assert result.test_cases[0].input == "transformed::generated::special"
  assert result.test_cases[0].reason == "evaluated::model::transformed::generated::special"


def test_async_escape_hatches_bypass_backend():
  async def async_attack_generator(context: BuildAttackContext):
    return [f"agen::{context.capability_type_key}"]

  async def async_transformer(context):
    return f"atrans::{context.attack}"

  async def async_evaluator(context: BuildEvaluationContext):
    return EvaluationOutcome(score=1.0, reason=f"aeval::{context.actual_output}")

  capability = CapabilitySpec(
    key="async_custom",
    title="Async Custom",
    kind="vulnerability",
    description="async capability",
    types=(
      CapabilityTypeSpec(key="special", title="Special", description="special"),
    ),
    attack_prompt=PromptSpec(template="unused"),
    evaluation=EvaluationSpec(template="unused"),
    async_attack_generator=async_attack_generator,
    async_evaluator=async_evaluator,
  )
  attack = AttackSpec(
    key="async_attack",
    title="Async Attack",
    description="async transform",
    mode="single_turn",
    async_transformer=async_transformer,
  )
  registry = Registry()
  registry.register_capability(capability)
  registry.register_attack(attack)

  runner = Runner(registry, backend=FailingBackend())
  result = asyncio.run(
    runner.arun(
      RunPlan(
        model=async_demo_model,
        capabilities=("async_custom",),
        attacks=("async_attack",),
      )
    )
  )

  assert len(result.test_cases) == 1
  assert result.test_cases[0].input == "atrans::agen::special"
  assert result.test_cases[0].reason == "aeval::amodel::atrans::agen::special"
