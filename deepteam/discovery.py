"""Canonical top-level home for DeepTeam extension discovery."""

from __future__ import annotations

from dataclasses import dataclass
from importlib import import_module
from importlib.metadata import EntryPoint, entry_points
from typing import Callable, Iterable, Protocol, Sequence, cast

from deepteam.registry import Extension, Registry, create_registry_from_extensions

ENTRY_POINT_GROUP = "deepteam.extensions"


@dataclass(frozen=True)
class LoadedExtension:
  name: str
  extension: Extension
  source: str


class ExtensionFactory(Protocol):
  def __call__(self) -> Extension: ...


def load_extension(value: object) -> Extension:
  if hasattr(value, "register"):
    return cast(Extension, value)

  if callable(value):
    produced = cast(Callable[[], object], value)()
    if hasattr(produced, "register"):
      return cast(Extension, produced)

  raise TypeError(
    "Extension loader must resolve to an Extension instance or a zero-argument "
    "factory that returns one."
  )


def load_extension_from_module(path: str) -> LoadedExtension:
  module_name, _, attr_name = path.partition(":")
  if not module_name or not attr_name:
    raise ValueError(
      "Module extension references must use the format 'package.module:object'"
    )

  module = import_module(module_name)
  value = getattr(module, attr_name)
  return LoadedExtension(
    name=attr_name,
    extension=load_extension(value),
    source=path,
  )


def _iter_group_entry_points(group: str) -> Sequence[EntryPoint]:
  all_entry_points = entry_points()
  if hasattr(all_entry_points, "select"):
    selected = all_entry_points.select(group=group)
    return list(selected)
  if isinstance(all_entry_points, dict):
    legacy_group = all_entry_points.get(group, ())
    return list(legacy_group)
  return []


def discover_extensions(group: str = ENTRY_POINT_GROUP) -> tuple[LoadedExtension, ...]:
  loaded: list[LoadedExtension] = []
  for entry_point_item in _iter_group_entry_points(group):
    extension = load_extension(entry_point_item.load())
    loaded.append(
      LoadedExtension(
        name=entry_point_item.name,
        extension=extension,
        source=f"entry_point:{group}:{entry_point_item.name}",
      )
    )
  return tuple(loaded)


def build_registry_with_discovery(
  *,
  base_registry: Registry | None = None,
  extensions: Iterable[Extension] = (),
  module_paths: Iterable[str] = (),
  entry_point_group: str = ENTRY_POINT_GROUP,
  include_entry_points: bool = True,
) -> Registry:
  loaded_extensions: list[Extension] = list(extensions)

  for module_path in module_paths:
    loaded_extensions.append(load_extension_from_module(module_path).extension)

  if include_entry_points:
    loaded_extensions.extend(
      loaded_extension.extension
      for loaded_extension in discover_extensions(entry_point_group)
    )

  return create_registry_from_extensions(
    loaded_extensions,
    base_registry=base_registry,
  )

__all__ = [
  "ENTRY_POINT_GROUP",
  "LoadedExtension",
  "build_registry_with_discovery",
  "discover_extensions",
  "load_extension",
  "load_extension_from_module",
]
