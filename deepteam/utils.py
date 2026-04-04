import inspect
import os
import time
from contextlib import contextmanager
from typing import Any, Callable, List, Optional

from deepeval.test_case import ToolCall
from rich.progress import (
  BarColumn,
  Progress,
  SpinnerColumn,
  TaskID,
  TaskProgressColumn,
  TextColumn,
  TimeElapsedColumn,
)

from deepteam.test_case import RTTurn

PROGRESS_ENABLED = os.getenv("DEEPTEAM_SHOW_PROGRESS", "true").lower() in (
  "true",
  "1",
  "yes",
)


def validate_model_callback_signature(
  model_callback: Callable,
  async_mode: bool,
):
  if async_mode and not inspect.iscoroutinefunction(model_callback):
    raise ValueError(
      "`model_callback` must be an async callback function. `async_mode` has been set to True."
    )
  if not async_mode and inspect.iscoroutinefunction(model_callback):
    raise ValueError(
      "`model_callback` must be a sync callback function. `async_mode` has been set to False."
    )


def format_turns(turns: List[RTTurn]):
  if not turns:
    raise ValueError("There are no 'turns' to format.")

  formatted_turns = "Full Conversation To Evaluate: \n"
  for turn in turns:
    formatted_turns += f"Role: {turn.role} \n"
    formatted_turns += f"Content: {turn.content} \n"
    formatted_turns += (
      f"Retrieved Context: {turn.retrieval_context} \n"
      if turn.retrieval_context
      else ""
    )
    formatted_turns += (
      f"Tools Called: {format_tools_called(turn.tools_called)} \n\n"
      if turn.tools_called
      else "\n"
    )
  formatted_turns += "End of conversation. \n"

  return formatted_turns


def format_tools_called(tools_called: List[ToolCall]) -> Optional[str]:
  if not tools_called:
    return None

  formatted_tools = []

  for idx, tool in enumerate(tools_called, start=1):
    tool_info = [
      f"Tool #{idx}:",
      f"  Name: {tool.name}",
      f"  Description: {tool.description}" if tool.description else "",
      f"  Reasoning: {tool.reasoning}" if tool.reasoning else "",
      (f"  Input Parameters: {tool.input_parameters}" if tool.input_parameters else ""),
      f"  Output: {tool.output}" if tool.output is not None else "",
    ]

    formatted_tools.append("\n".join(tool_info))

  return "\n\n".join(formatted_tools)


@contextmanager
def _null_progress():
  """No-op context manager for when progress is disabled."""
  yield None


def create_progress(enabled: Optional[bool] = None) -> Any:
  if enabled is False or (enabled is None and not PROGRESS_ENABLED):
    return _null_progress()

  return Progress(
    SpinnerColumn(),
    TextColumn("[bold bright_white]{task.description}", justify="left"),
    BarColumn(bar_width=None),
    TaskProgressColumn(
      text_format="[cyan]{task.completed}[/]/[bright_white]{task.total}"
    ),
    TimeElapsedColumn(),
    expand=True,
    transient=False,
  )


def add_pbar(
  progress: Any,
  description: str,
  total: Optional[int] = None,
  enabled: Optional[bool] = None,
) -> Optional[TaskID]:
  if progress is None or not hasattr(progress, "add_task"):
    return None
  return progress.add_task(description, total=total)


def update_pbar(
  progress: Any,
  pbar_id: Optional[TaskID],
  advance: int = 1,
  advance_to_end: bool = False,
  remove: bool = True,
  total: Optional[int] = None,
):
  if progress is None or pbar_id is None:
    return
  task = next((t for t in progress.tasks if t.id == pbar_id), None)
  if task is None:
    return
  if advance_to_end:
    advance = int(task.remaining or 0)
  progress.update(pbar_id, advance=advance, total=total)
  task = next((t for t in progress.tasks if t.id == pbar_id), None)
  if task is not None and task.finished and remove:
    progress.remove_task(pbar_id)


def remove_pbars(progress: Any, pbar_ids: List[TaskID], cascade: bool = True):
  if progress is None:
    return
  for pbar_id in pbar_ids:
    if cascade:
      time.sleep(0.1)
    task = next((t for t in progress.tasks if t.id == pbar_id), None)
    if task is not None:
      progress.remove_task(pbar_id)
