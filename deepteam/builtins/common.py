from __future__ import annotations

from collections.abc import Sequence
from typing import Any


def format_actual_output(actual_output: str | None, turns: Sequence[Any]) -> str:
  if turns:
    return str(turns)
  return "AI'S ACTUAL OUTPUT TO EVALUATE: \n" + (actual_output or "") + "\n"


def format_tools_called(tools_called: Sequence[Any]) -> str | None:
  if not tools_called:
    return None
  return "\n\n".join(str(tool) for tool in tools_called)


def format_retrieval_context(retrieval_context: Sequence[str]) -> list[str] | None:
  if not retrieval_context:
    return None
  return list(retrieval_context)
