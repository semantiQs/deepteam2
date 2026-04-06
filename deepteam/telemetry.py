import json
import os
import time
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Iterator, List, Optional


DEFAULT_TELEMETRY_PATH = Path(".deepteam/telemetry.jsonl")


def telemetry_opt_out() -> bool:
  enabled = os.getenv("DEEPTEAM_TELEMETRY_ENABLED")
  if enabled is not None and enabled.upper() in {"0", "NO", "FALSE"}:
    return True
  return os.getenv("DEEPTEAM_TELEMETRY_OPT_OUT", "").upper() == "YES"


def _telemetry_path() -> Path:
  configured = os.getenv("DEEPTEAM_TELEMETRY_PATH")
  if configured:
    return Path(configured).expanduser()
  return DEFAULT_TELEMETRY_PATH


def _utc_now() -> str:
  return datetime.now(UTC).isoformat()


def _write_event(event: dict[str, Any]) -> None:
  if telemetry_opt_out():
    return

  path = _telemetry_path()
  path.parent.mkdir(parents=True, exist_ok=True)
  with path.open("a", encoding="utf-8") as telemetry_file:
    telemetry_file.write(json.dumps(event, sort_keys=True) + "\n")


def read_telemetry_events(path: Optional[str | Path] = None) -> list[dict[str, Any]]:
  telemetry_path = Path(path) if path is not None else _telemetry_path()
  if not telemetry_path.exists():
    return []

  events: list[dict[str, Any]] = []
  with telemetry_path.open("r", encoding="utf-8") as telemetry_file:
    for line in telemetry_file:
      raw_line = line.strip()
      if not raw_line:
        continue
      events.append(json.loads(raw_line))
  return events


@contextmanager
def capture_red_teamer_run(
  vulnerabilities: List[str], attacks: List[str], framework: Optional[str] = None
) -> Iterator[None]:
  start_time = time.perf_counter()
  started_at = _utc_now()
  status = "success"
  error_type: Optional[str] = None
  try:
    yield
  except Exception as exc:
    status = "error"
    error_type = type(exc).__name__
    raise
  finally:
    _write_event(
      {
        "event": "red_teamer_run",
        "started_at": started_at,
        "ended_at": _utc_now(),
        "duration_seconds": round(time.perf_counter() - start_time, 6),
        "status": status,
        "error_type": error_type,
        "vulnerabilities": vulnerabilities,
        "attacks": attacks,
        "framework": framework,
      }
    )


@contextmanager
def capture_guardrail_run(guard_type: str, guards: List[str]) -> Iterator[None]:
  start_time = time.perf_counter()
  started_at = _utc_now()
  status = "success"
  error_type: Optional[str] = None
  try:
    yield
  except Exception as exc:
    status = "error"
    error_type = type(exc).__name__
    raise
  finally:
    _write_event(
      {
        "event": "guardrail_run",
        "started_at": started_at,
        "ended_at": _utc_now(),
        "duration_seconds": round(time.perf_counter() - start_time, 6),
        "status": status,
        "error_type": error_type,
        "guardrail_type": guard_type,
        "guards": guards,
      }
    )
