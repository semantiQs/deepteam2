from __future__ import annotations

from deepteam.v2.builtins.catalog import register_builtins
from deepteam.v2.discovery import build_registry_with_discovery
from deepteam.v2.registry import Registry

_DEFAULT_REGISTRY: Registry | None = None


def create_builtin_registry() -> Registry:
  return register_builtins(Registry())


def create_default_registry(*, include_extensions: bool = True) -> Registry:
  base_registry = create_builtin_registry()
  if not include_extensions:
    return base_registry
  return build_registry_with_discovery(base_registry=base_registry)


def get_default_registry(*, include_extensions: bool = True) -> Registry:
  global _DEFAULT_REGISTRY
  if not include_extensions:
    return create_builtin_registry()

  if _DEFAULT_REGISTRY is None:
    _DEFAULT_REGISTRY = create_default_registry(include_extensions=True)
  return _DEFAULT_REGISTRY.clone()
