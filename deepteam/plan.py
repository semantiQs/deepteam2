"""Canonical top-level home for DeepTeam planning models."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping, Optional

from deepteam.specs import AttackSpec, CapabilitySpec, FrameworkSpec


@dataclass(frozen=True)
class RunConfig:
  attacks_per_type: int = 1
  ignore_errors: bool = True
  async_mode: bool = True
  max_concurrent: int = 10
  metadata: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class RunPlan:
  model: Any
  capabilities: tuple[str, ...] = ()
  attacks: tuple[str, ...] = ()
  framework: Optional[str] = None
  purpose: Optional[str] = None
  config: RunConfig = field(default_factory=RunConfig)


@dataclass(frozen=True)
class ResolvedRunPlan:
  model: Any
  capabilities: tuple[CapabilitySpec, ...]
  attacks: tuple[AttackSpec, ...]
  framework: Optional[FrameworkSpec]
  purpose: Optional[str]
  config: RunConfig

__all__ = [
  "ResolvedRunPlan",
  "RunConfig",
  "RunPlan",
]
