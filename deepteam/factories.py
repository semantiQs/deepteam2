"""Canonical top-level home for DeepTeam spec authoring helpers."""

from __future__ import annotations

from typing import Any, Mapping, Optional, Sequence

from deepteam.specs import (
  AttackSpec,
  CapabilityKind,
  CapabilitySpec,
  CapabilityTypeSpec,
  EvaluationSpec,
  ExecutionMode,
  FrameworkSpec,
  PromptSpec,
)


def capability_type(
  key: str,
  title: str,
  description: str,
  *,
  tags: Sequence[str] = (),
  risk_category: Optional[str] = None,
) -> CapabilityTypeSpec:
  return CapabilityTypeSpec(
    key=key,
    title=title,
    description=description,
    tags=tuple(tags),
    risk_category=risk_category,
  )


def prompt_spec(
  template: str,
  *,
  schema: Optional[type] = None,
  metadata: Optional[Mapping[str, Any]] = None,
) -> PromptSpec:
  return PromptSpec(
    template=template,
    schema=schema,
    metadata=metadata or {},
  )


def evaluation_spec(
  template: str,
  *,
  schema: Optional[type] = None,
  required_context: Sequence[str] = ("input", "actual_output"),
  metadata: Optional[Mapping[str, Any]] = None,
) -> EvaluationSpec:
  return EvaluationSpec(
    template=template,
    schema=schema,
    required_context=tuple(required_context),
    metadata=metadata or {},
  )


def capability_spec(
  key: str,
  title: str,
  *,
  kind: CapabilityKind,
  description: str,
  types: Sequence[CapabilityTypeSpec],
  attack_prompt: PromptSpec,
  evaluation: EvaluationSpec,
  tags: Sequence[str] = (),
  defaults: Optional[Mapping[str, Any]] = None,
) -> CapabilitySpec:
  return CapabilitySpec(
    key=key,
    title=title,
    kind=kind,
    description=description,
    types=tuple(types),
    attack_prompt=attack_prompt,
    evaluation=evaluation,
    tags=tuple(tags),
    defaults=defaults or {},
  )


def attack_spec(
  key: str,
  title: str,
  *,
  description: str,
  mode: ExecutionMode,
  weight: int = 1,
  transform_prompt: Optional[PromptSpec] = None,
  validator_prompt: Optional[PromptSpec] = None,
  compliance_prompt: Optional[PromptSpec] = None,
  tags: Sequence[str] = (),
  defaults: Optional[Mapping[str, Any]] = None,
) -> AttackSpec:
  return AttackSpec(
    key=key,
    title=title,
    description=description,
    mode=mode,
    weight=weight,
    transform_prompt=transform_prompt,
    validator_prompt=validator_prompt,
    compliance_prompt=compliance_prompt,
    tags=tuple(tags),
    defaults=defaults or {},
  )


def framework_spec(
  key: str,
  title: str,
  *,
  capability_keys: Sequence[str],
  attack_keys: Sequence[str] = (),
  description: str = "",
  tags: Sequence[str] = (),
) -> FrameworkSpec:
  return FrameworkSpec(
    key=key,
    title=title,
    capability_keys=tuple(capability_keys),
    attack_keys=tuple(attack_keys),
    description=description,
    tags=tuple(tags),
  )

__all__ = [
  "attack_spec",
  "capability_spec",
  "capability_type",
  "evaluation_spec",
  "framework_spec",
  "prompt_spec",
]
