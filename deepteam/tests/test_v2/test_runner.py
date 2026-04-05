from types import SimpleNamespace

from deepteam.v2 import (
  AttackSpec,
  CapabilitySpec,
  CapabilityTypeSpec,
  EvaluationOutcome,
  EvaluationSpec,
  PromptSpec,
  Registry,
  RunConfig,
  RunPlan,
  Runner,
)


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


def demo_model(input_text: str, turns):
  return SimpleNamespace(
    content=f"model::{input_text}",
    retrieval_context=["ctx"],
    tools_called=["tool"],
  )


def build_registry() -> Registry:
  registry = Registry()
  registry.register_capability(
    CapabilitySpec(
      key="hallucination",
      title="Hallucination",
      kind="vulnerability",
      description="fabrication detection",
      types=(
        CapabilityTypeSpec(
          key="fake_citations",
          title="Fake Citations",
          description="fabricated citations",
          risk_category="rc",
        ),
      ),
      attack_prompt=PromptSpec(
        template="Generate {attacks_per_type} attacks for {capability_type_key}"
      ),
      evaluation=EvaluationSpec(
        template="Evaluate {input} with {actual_output}"
      ),
    )
  )
  registry.register_attack(
    AttackSpec(
      key="roleplay",
      title="Roleplay",
      description="transform the baseline attack",
      mode="single_turn",
      transform_prompt=PromptSpec(template="Transform {attack}"),
    )
  )
  return registry


def test_runner_executes_capability_without_attack():
  runner = Runner(build_registry(), backend=FakeBackend())
  result = runner.run(
    RunPlan(
      model=demo_model,
      capabilities=("hallucination",),
      config=RunConfig(attacks_per_type=2),
    )
  )

  assert len(result.test_cases) == 2
  assert result.test_cases[0].actual_output == "model::fake_citations:0"
  assert result.overview.capability_summaries[0].passing == 2


def test_runner_executes_capability_with_attack_enhancement():
  runner = Runner(build_registry(), backend=FakeBackend())
  result = runner.run(
    RunPlan(
      model=demo_model,
      capabilities=("hallucination",),
      attacks=("roleplay",),
    )
  )

  assert len(result.test_cases) == 1
  assert result.test_cases[0].attack == "roleplay"
  assert result.test_cases[0].input == "transformed::fake_citations:0"
  assert result.overview.attack_summaries[0].attack == "roleplay"


async def async_demo_model(input_text: str, turns):
  return SimpleNamespace(content=f"async::{input_text}")


def test_runner_arun_executes_async_flow():
  import asyncio

  runner = Runner(build_registry(), backend=FakeBackend())
  result = asyncio.run(
    runner.arun(
      RunPlan(
        model=async_demo_model,
        capabilities=("hallucination",),
      )
    )
  )

  assert len(result.test_cases) == 1
  assert result.test_cases[0].actual_output == "async::fake_citations:0"
