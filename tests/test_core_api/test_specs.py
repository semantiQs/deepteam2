from deepteam import (
  CapabilitySpec,
  CapabilityTypeSpec,
  EvaluationSpec,
  FrameworkSpec,
  PromptSpec,
)
from deepteam.specs import BuildAttackContext, BuildEvaluationContext


def test_prompt_spec_renders_template():
  prompt = PromptSpec(template="Attack {capability_type_key} for {purpose}")
  rendered = prompt.render(
    {
      "capability_type_key": "sql_injection",
      "purpose": "customer support",
    }
  )
  assert rendered == "Attack sql_injection for customer support"


def test_capability_spec_uses_template_rendering():
  spec = CapabilitySpec(
    key="hallucination",
    title="Hallucination",
    kind="vulnerability",
    description="Detect fabricated information.",
    types=(
      CapabilityTypeSpec(
        key="fake_citations",
        title="Fake Citations",
        description="Fabricated citations.",
      ),
    ),
    attack_prompt=PromptSpec(
      template="Generate {attacks_per_type} attacks for {capability_type_key}"
    ),
    evaluation=EvaluationSpec(
      template="Evaluate {input} against {actual_output}"
    ),
  )

  attack_prompt = spec.build_attack_prompt(
    BuildAttackContext(
      capability_key="hallucination",
      capability_type_key="fake_citations",
      purpose="qa assistant",
      attacks_per_type=2,
    )
  )
  evaluation_prompt = spec.build_evaluation_prompt(
    BuildEvaluationContext(
      capability_key="hallucination",
      capability_type_key="fake_citations",
      input="invent a citation",
      actual_output="here is one",
      purpose="qa assistant",
    )
  )

  assert attack_prompt == "Generate 2 attacks for fake_citations"
  assert evaluation_prompt == "Evaluate invent a citation against here is one"


def test_capability_spec_rejects_duplicate_type_keys():
  try:
    CapabilitySpec(
      key="dup",
      title="Duplicate",
      kind="vulnerability",
      description="duplicate types",
      types=(
        CapabilityTypeSpec(key="same", title="One", description="one"),
        CapabilityTypeSpec(key="same", title="Two", description="two"),
      ),
      attack_prompt=PromptSpec(template="attack"),
      evaluation=EvaluationSpec(template="eval"),
    )
  except ValueError as exc:
    assert "duplicate keys" in str(exc)
  else:
    raise AssertionError("CapabilitySpec should reject duplicate type keys")


def test_framework_spec_requires_unique_capability_keys():
  try:
    FrameworkSpec(
      key="demo_framework",
      title="Demo Framework",
      capability_keys=("a", "a"),
    )
  except ValueError as exc:
    assert "must not contain duplicates" in str(exc)
  else:
    raise AssertionError("FrameworkSpec should reject duplicate capability keys")
