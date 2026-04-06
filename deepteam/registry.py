"""Canonical top-level home for DeepTeam registries and extensions."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Iterable, Protocol, Tuple, TypeVar

from deepteam.specs import AttackSpec, CapabilitySpec, FrameworkSpec


class Extension(Protocol):
  def register(self, registry: "Registry") -> None: ...


@dataclass(frozen=True)
class RegistrySnapshot:
  capabilities: tuple[str, ...]
  attacks: tuple[str, ...]
  frameworks: tuple[str, ...]


RegistryValue = TypeVar(
  "RegistryValue",
  CapabilitySpec,
  AttackSpec,
  FrameworkSpec,
)


class Registry:
  def __init__(self):
    self._capabilities: Dict[str, CapabilitySpec] = {}
    self._attacks: Dict[str, AttackSpec] = {}
    self._frameworks: Dict[str, FrameworkSpec] = {}

  def register_capability(self, spec: CapabilitySpec) -> None:
    self._register(self._capabilities, spec.key, spec, "capability")

  def register_attack(self, spec: AttackSpec) -> None:
    self._register(self._attacks, spec.key, spec, "attack")

  def register_framework(self, spec: FrameworkSpec) -> None:
    self._register(self._frameworks, spec.key, spec, "framework")

  def apply_extension(self, extension: Extension) -> None:
    extension.register(self)

  def apply_extensions(self, extensions: Iterable[Extension]) -> None:
    for extension in extensions:
      self.apply_extension(extension)

  def merge(self, other: "Registry") -> None:
    for capability in other.list_capabilities():
      self.register_capability(capability)
    for attack in other.list_attacks():
      self.register_attack(attack)
    for framework in other.list_frameworks():
      self.register_framework(framework)

  def get_capability(self, key: str) -> CapabilitySpec:
    return self._get(self._capabilities, key, "capability")

  def get_attack(self, key: str) -> AttackSpec:
    return self._get(self._attacks, key, "attack")

  def get_framework(self, key: str) -> FrameworkSpec:
    return self._get(self._frameworks, key, "framework")

  def list_capabilities(self) -> Tuple[CapabilitySpec, ...]:
    return tuple(self._capabilities.values())

  def list_attacks(self) -> Tuple[AttackSpec, ...]:
    return tuple(self._attacks.values())

  def list_frameworks(self) -> Tuple[FrameworkSpec, ...]:
    return tuple(self._frameworks.values())

  def snapshot(self) -> RegistrySnapshot:
    return RegistrySnapshot(
      capabilities=tuple(sorted(self._capabilities)),
      attacks=tuple(sorted(self._attacks)),
      frameworks=tuple(sorted(self._frameworks)),
    )

  def clone(self) -> "Registry":
    clone = Registry()
    for capability in self._capabilities.values():
      clone.register_capability(capability)
    for attack in self._attacks.values():
      clone.register_attack(attack)
    for framework in self._frameworks.values():
      clone.register_framework(framework)
    return clone

  @staticmethod
  def _register(
    store: Dict[str, RegistryValue],
    key: str,
    value: RegistryValue,
    kind: str,
  ) -> None:
    if key in store:
      raise ValueError(f"Duplicate {kind} registered for key '{key}'")
    store[key] = value

  @staticmethod
  def _get(
    store: Dict[str, RegistryValue],
    key: str,
    kind: str,
  ) -> RegistryValue:
    try:
      return store[key]
    except KeyError as exc:
      raise KeyError(f"Unknown {kind} '{key}'") from exc


def create_registry(
  capabilities: Iterable[CapabilitySpec] = (),
  attacks: Iterable[AttackSpec] = (),
  frameworks: Iterable[FrameworkSpec] = (),
) -> Registry:
  registry = Registry()
  for capability in capabilities:
    registry.register_capability(capability)
  for attack in attacks:
    registry.register_attack(attack)
  for framework in frameworks:
    registry.register_framework(framework)
  return registry


def create_registry_from_extensions(
  extensions: Iterable[Extension],
  *,
  base_registry: Registry | None = None,
) -> Registry:
  registry = base_registry.clone() if base_registry is not None else Registry()
  registry.apply_extensions(extensions)
  return registry

__all__ = [
  "Extension",
  "Registry",
  "RegistrySnapshot",
  "create_registry",
  "create_registry_from_extensions",
]
