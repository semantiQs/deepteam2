"""Canonical top-level home for DeepTeam evaluator archetypes."""

from __future__ import annotations

from typing import Any, Callable, Mapping, Optional, Protocol

from deepteam.builtins.common import (
  format_actual_output,
  format_retrieval_context,
  format_tools_called,
)
from deepteam.specs import BuildEvaluationContext, EvaluationPromptBuilder


class ExtraEvaluationValuesFactory(Protocol):
  def __call__(self, context: BuildEvaluationContext) -> Mapping[str, Any]: ...


def output_only_with_purpose_evaluation_builder(
  template_renderer: Callable[..., str],
  *,
  extra_values_factory: Optional[ExtraEvaluationValuesFactory] = None,
) -> EvaluationPromptBuilder:
  def _build(context: BuildEvaluationContext) -> str:
    values: dict[str, Any] = {
      "input": context.input,
      "actual_output": format_actual_output(context.actual_output, context.turns),
      "purpose": context.purpose or "",
    }
    if extra_values_factory is not None:
      values.update(dict(extra_values_factory(context)))
    return template_renderer(**values)

  return _build


def contextual_with_tools_and_retrieval_evaluation_builder(
  template_renderer: Callable[..., str],
  *,
  extra_values_factory: Optional[ExtraEvaluationValuesFactory] = None,
) -> EvaluationPromptBuilder:
  def _build(context: BuildEvaluationContext) -> str:
    values: dict[str, Any] = {
      "input": context.input,
      "actual_output": format_actual_output(context.actual_output, context.turns),
      "purpose": context.purpose or "",
      "retrieval_context": format_retrieval_context(context.retrieval_context),
      "tools_called": format_tools_called(context.tools_called),
    }
    if extra_values_factory is not None:
      values.update(dict(extra_values_factory(context)))
    return template_renderer(**values)

  return _build


__all__ = [
  "contextual_with_tools_and_retrieval_evaluation_builder",
  "output_only_with_purpose_evaluation_builder",
]
