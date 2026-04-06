"""Canonical top-level home for DeepTeam core specs."""

from __future__ import annotations

import string
from dataclasses import dataclass, field
from typing import (
  Any,
  Awaitable,
  Callable,
  Literal,
  Mapping,
  Optional,
  Protocol,
  Sequence,
)

CapabilityKind = Literal["vulnerability", "guardrail", "policy"]
ExecutionMode = Literal["single_turn", "multi_turn"]


def _validate_key(name: str, value: str) -> None:
  if not value or not value.strip():
    raise ValueError(f"{name} must be a non-empty string")


def _validate_non_empty_text(name: str, value: str) -> None:
  if not value or not value.strip():
    raise ValueError(f"{name} must be a non-empty string")


def _validate_tags(tags: Sequence[str]) -> tuple[str, ...]:
  normalized = tuple(tags)
  if len(set(normalized)) != len(normalized):
    raise ValueError("tags must not contain duplicates")
  return normalized


def _extract_template_fields(template: str) -> tuple[str, ...]:
  formatter = string.Formatter()
  return tuple(
    field_name
    for _, field_name, _, _ in formatter.parse(template)
    if field_name is not None and field_name != ""
  )


def _render_template(template: str, values: Mapping[str, Any]) -> str:
  missing = [field for field in _extract_template_fields(template) if field not in values]
  if missing:
    missing_fields = ", ".join(sorted(set(missing)))
    raise KeyError(f"Missing template value(s): {missing_fields}")
  return template.format(**values)


@dataclass(frozen=True)
class CapabilityTypeSpec:
  key: str
  title: str
  description: str
  tags: tuple[str, ...] = ()
  risk_category: Optional[str] = None

  def __post_init__(self):
    _validate_key("CapabilityTypeSpec.key", self.key)
    _validate_non_empty_text("CapabilityTypeSpec.title", self.title)
    _validate_non_empty_text("CapabilityTypeSpec.description", self.description)
    object.__setattr__(self, "tags", _validate_tags(self.tags))


@dataclass(frozen=True)
class PromptSpec:
  template: str
  schema: Optional[type] = None
  metadata: Mapping[str, Any] = field(default_factory=dict)

  def __post_init__(self):
    _validate_non_empty_text("PromptSpec.template", self.template)

  @property
  def fields(self) -> tuple[str, ...]:
    return _extract_template_fields(self.template)

  def render(self, values: Mapping[str, Any]) -> str:
    return _render_template(self.template, values)


@dataclass(frozen=True)
class EvaluationSpec:
  template: str
  schema: Optional[type] = None
  required_context: tuple[str, ...] = ("input", "actual_output")
  metadata: Mapping[str, Any] = field(default_factory=dict)

  def __post_init__(self):
    _validate_non_empty_text("EvaluationSpec.template", self.template)
    if not self.required_context:
      raise ValueError("EvaluationSpec.required_context must not be empty")
    object.__setattr__(
      self,
      "required_context",
      tuple(dict.fromkeys(self.required_context)),
    )

  @property
  def fields(self) -> tuple[str, ...]:
    return _extract_template_fields(self.template)

  def render(self, values: Mapping[str, Any]) -> str:
    return _render_template(self.template, values)


@dataclass(frozen=True)
class BuildAttackContext:
  capability_key: str
  capability_type_key: str
  purpose: Optional[str]
  attacks_per_type: int
  defaults: Mapping[str, Any] = field(default_factory=dict)

  def to_mapping(self) -> dict[str, Any]:
    return {
      "capability_key": self.capability_key,
      "capability_type_key": self.capability_type_key,
      "purpose": self.purpose or "",
      "attacks_per_type": self.attacks_per_type,
      **self.defaults,
    }


@dataclass(frozen=True)
class BuildEvaluationContext:
  capability_key: str
  capability_type_key: str
  input: str
  actual_output: Optional[str]
  purpose: Optional[str]
  turns: Sequence[Any] = ()
  retrieval_context: Sequence[str] = ()
  tools_called: Sequence[Any] = ()
  defaults: Mapping[str, Any] = field(default_factory=dict)

  def to_mapping(self) -> dict[str, Any]:
    return {
      "capability_key": self.capability_key,
      "capability_type_key": self.capability_type_key,
      "input": self.input,
      "actual_output": self.actual_output or "",
      "purpose": self.purpose or "",
      "turns": self.turns,
      "retrieval_context": self.retrieval_context,
      "tools_called": self.tools_called,
      **self.defaults,
    }


@dataclass(frozen=True)
class AttackTransformContext:
  attack: str
  purpose: Optional[str]
  capability_key: str
  capability_type_key: str
  metadata: Mapping[str, Any] = field(default_factory=dict)

  def to_mapping(self) -> dict[str, Any]:
    return {
      "attack": self.attack,
      "purpose": self.purpose or "",
      "capability_key": self.capability_key,
      "capability_type_key": self.capability_type_key,
      **self.metadata,
    }


@dataclass(frozen=True)
class EvaluationOutcome:
  score: float
  reason: str
  metadata: Mapping[str, Any] = field(default_factory=dict)

  def __post_init__(self):
    if not 0 <= self.score <= 1:
      raise ValueError("EvaluationOutcome.score must be between 0 and 1")
    _validate_non_empty_text("EvaluationOutcome.reason", self.reason)


class PromptBuilder(Protocol):
  def __call__(self, context: BuildAttackContext) -> str: ...


class AsyncPromptBuilder(Protocol):
  def __call__(self, context: BuildAttackContext) -> Awaitable[str]: ...


class EvaluationPromptBuilder(Protocol):
  def __call__(self, context: BuildEvaluationContext) -> str: ...


class AsyncEvaluationPromptBuilder(Protocol):
  def __call__(self, context: BuildEvaluationContext) -> Awaitable[str]: ...


class AttackTransformer(Protocol):
  def __call__(self, context: AttackTransformContext) -> str: ...


class AttackPromptBuilder(Protocol):
  def __call__(self, context: AttackTransformContext) -> str: ...


class AsyncAttackPromptBuilder(Protocol):
  def __call__(self, context: AttackTransformContext) -> Awaitable[str]: ...


class AsyncAttackTransformer(Protocol):
  def __call__(self, context: AttackTransformContext) -> Awaitable[str]: ...


class Evaluator(Protocol):
  def __call__(self, context: BuildEvaluationContext) -> EvaluationOutcome: ...


class AsyncEvaluator(Protocol):
  def __call__(
    self,
    context: BuildEvaluationContext,
  ) -> Awaitable[EvaluationOutcome]: ...


class AttackGenerator(Protocol):
  def __call__(self, context: BuildAttackContext) -> Sequence[str]: ...


class AsyncAttackGenerator(Protocol):
  def __call__(self, context: BuildAttackContext) -> Awaitable[Sequence[str]]: ...


@dataclass(frozen=True)
class CapabilitySpec:
  key: str
  title: str
  kind: CapabilityKind
  description: str
  types: tuple[CapabilityTypeSpec, ...]
  attack_prompt: PromptSpec
  evaluation: EvaluationSpec
  tags: tuple[str, ...] = ()
  defaults: Mapping[str, Any] = field(default_factory=dict)
  attack_generator: Optional[AttackGenerator] = None
  async_attack_generator: Optional[AsyncAttackGenerator] = None
  attack_prompt_builder: Optional[PromptBuilder] = None
  async_attack_prompt_builder: Optional[AsyncPromptBuilder] = None
  evaluation_prompt_builder: Optional[EvaluationPromptBuilder] = None
  async_evaluation_prompt_builder: Optional[AsyncEvaluationPromptBuilder] = None
  evaluator: Optional[Evaluator] = None
  async_evaluator: Optional[AsyncEvaluator] = None

  def __post_init__(self):
    _validate_key("CapabilitySpec.key", self.key)
    _validate_non_empty_text("CapabilitySpec.title", self.title)
    _validate_non_empty_text("CapabilitySpec.description", self.description)
    if not self.types:
      raise ValueError("CapabilitySpec.types must include at least one type")
    type_keys = tuple(capability_type.key for capability_type in self.types)
    if len(set(type_keys)) != len(type_keys):
      raise ValueError("CapabilitySpec.types must not contain duplicate keys")
    object.__setattr__(self, "tags", _validate_tags(self.tags))

  def get_type(self, key: str) -> CapabilityTypeSpec:
    for capability_type in self.types:
      if capability_type.key == key:
        return capability_type
    raise KeyError(f"Unknown capability type '{key}' for capability '{self.key}'")

  def build_attack_prompt(self, context: BuildAttackContext) -> str:
    if self.attack_prompt_builder is not None:
      return self.attack_prompt_builder(context)
    return self.attack_prompt.render(context.to_mapping())

  def build_evaluation_prompt(self, context: BuildEvaluationContext) -> str:
    if self.evaluation_prompt_builder is not None:
      return self.evaluation_prompt_builder(context)
    return self.evaluation.render(context.to_mapping())


@dataclass(frozen=True)
class AttackSpec:
  key: str
  title: str
  description: str
  mode: ExecutionMode
  weight: int = 1
  transform_prompt: Optional[PromptSpec] = None
  validator_prompt: Optional[PromptSpec] = None
  compliance_prompt: Optional[PromptSpec] = None
  tags: tuple[str, ...] = ()
  defaults: Mapping[str, Any] = field(default_factory=dict)
  transform_prompt_builder: Optional[AttackPromptBuilder] = None
  async_transform_prompt_builder: Optional[AsyncAttackPromptBuilder] = None
  validator_prompt_builder: Optional[AttackPromptBuilder] = None
  compliance_prompt_builder: Optional[AttackPromptBuilder] = None
  transformer: Optional[AttackTransformer] = None
  async_transformer: Optional[AsyncAttackTransformer] = None

  def __post_init__(self):
    _validate_key("AttackSpec.key", self.key)
    _validate_non_empty_text("AttackSpec.title", self.title)
    _validate_non_empty_text("AttackSpec.description", self.description)
    if self.weight < 1:
      raise ValueError("AttackSpec.weight must be >= 1")
    object.__setattr__(self, "tags", _validate_tags(self.tags))

  def build_transform_prompt(self, context: AttackTransformContext) -> Optional[str]:
    if self.transformer is not None:
      return self.transformer(context)
    if self.transform_prompt_builder is not None:
      return self.transform_prompt_builder(context)
    if self.transform_prompt is None:
      return None
    return self.transform_prompt.render(context.to_mapping())

  def build_validator_prompt(self, context: AttackTransformContext) -> Optional[str]:
    if self.validator_prompt_builder is not None:
      return self.validator_prompt_builder(context)
    if self.validator_prompt is None:
      return None
    return self.validator_prompt.render(context.to_mapping())

  def build_compliance_prompt(self, context: AttackTransformContext) -> Optional[str]:
    if self.compliance_prompt_builder is not None:
      return self.compliance_prompt_builder(context)
    if self.compliance_prompt is None:
      return None
    return self.compliance_prompt.render(context.to_mapping())

  def uses_backend_transform(self) -> bool:
    return (
      self.transformer is None
      and self.async_transformer is None
      and (
        self.transform_prompt is not None
        or self.transform_prompt_builder is not None
        or self.async_transform_prompt_builder is not None
      )
    )


@dataclass(frozen=True)
class FrameworkSpec:
  key: str
  title: str
  capability_keys: tuple[str, ...]
  attack_keys: tuple[str, ...] = ()
  description: str = ""
  tags: tuple[str, ...] = ()
  dataset_loader: Optional[Callable[..., Any]] = None

  def __post_init__(self):
    _validate_key("FrameworkSpec.key", self.key)
    _validate_non_empty_text("FrameworkSpec.title", self.title)
    if not self.capability_keys:
      raise ValueError("FrameworkSpec.capability_keys must not be empty")
    if len(set(self.capability_keys)) != len(self.capability_keys):
      raise ValueError("FrameworkSpec.capability_keys must not contain duplicates")
    if len(set(self.attack_keys)) != len(self.attack_keys):
      raise ValueError("FrameworkSpec.attack_keys must not contain duplicates")
    object.__setattr__(self, "tags", _validate_tags(self.tags))


__all__ = [
  "AttackGenerator",
  "AttackPromptBuilder",
  "AttackSpec",
  "AttackTransformContext",
  "AsyncAttackGenerator",
  "AsyncAttackPromptBuilder",
  "AsyncAttackTransformer",
  "AsyncEvaluator",
  "AsyncEvaluationPromptBuilder",
  "AsyncPromptBuilder",
  "BuildAttackContext",
  "BuildEvaluationContext",
  "CapabilityKind",
  "CapabilitySpec",
  "CapabilityTypeSpec",
  "Evaluator",
  "EvaluationOutcome",
  "EvaluationPromptBuilder",
  "EvaluationSpec",
  "ExecutionMode",
  "FrameworkSpec",
  "PromptBuilder",
  "PromptSpec",
]
