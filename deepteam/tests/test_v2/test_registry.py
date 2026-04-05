from deepteam.v2.discovery import build_registry_with_discovery, load_extension
from deepteam.v2.registry import Registry, create_registry_from_extensions
from deepteam.v2.specs import CapabilitySpec, CapabilityTypeSpec, EvaluationSpec, PromptSpec


class DemoExtension:
  def register(self, registry: Registry) -> None:
    registry.register_capability(
      CapabilitySpec(
        key="demo",
        title="Demo",
        kind="vulnerability",
        description="demo capability",
        types=(
          CapabilityTypeSpec(
            key="demo_type",
            title="Demo Type",
            description="demo type",
          ),
        ),
        attack_prompt=PromptSpec(template="attack"),
        evaluation=EvaluationSpec(template="eval"),
      )
    )


class DemoFactory:
  def __call__(self) -> DemoExtension:
    return DemoExtension()


def test_registry_can_be_created_from_extensions():
  registry = create_registry_from_extensions((DemoExtension(),))
  assert registry.get_capability("demo").title == "Demo"


def test_load_extension_accepts_instances_and_factories():
  instance = load_extension(DemoExtension())
  factory = load_extension(DemoFactory())

  assert hasattr(instance, "register")
  assert hasattr(factory, "register")


def test_build_registry_with_discovery_uses_explicit_extensions():
  base_registry = Registry()
  registry = build_registry_with_discovery(
    base_registry=base_registry,
    extensions=(DemoExtension(),),
    include_entry_points=False,
  )

  assert registry.get_capability("demo").description == "demo capability"
