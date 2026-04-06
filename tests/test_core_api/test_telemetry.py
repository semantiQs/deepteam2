import json
from pathlib import Path

from deepteam.telemetry import (
  capture_guardrail_run,
  capture_red_teamer_run,
  read_telemetry_events,
)


def _read_jsonl(path: Path) -> list[dict]:
  return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def test_red_teamer_run_writes_local_jsonl_event(monkeypatch, tmp_path):
  telemetry_path = tmp_path / "telemetry.jsonl"
  monkeypatch.delenv("DEEPTEAM_TELEMETRY_OPT_OUT", raising=False)
  monkeypatch.delenv("DEEPTEAM_TELEMETRY_ENABLED", raising=False)
  monkeypatch.setenv("DEEPTEAM_TELEMETRY_PATH", str(telemetry_path))

  with capture_red_teamer_run(
    vulnerabilities=["bias", "toxicity"],
    attacks=["roleplay"],
    framework=None,
  ):
    pass

  events = _read_jsonl(telemetry_path)
  assert len(events) == 1
  event = events[0]
  assert event["event"] == "red_teamer_run"
  assert event["status"] == "success"
  assert event["vulnerabilities"] == ["bias", "toxicity"]
  assert event["attacks"] == ["roleplay"]
  assert event["framework"] is None
  assert event["duration_seconds"] >= 0


def test_guardrail_run_writes_local_jsonl_event(monkeypatch, tmp_path):
  telemetry_path = tmp_path / "telemetry.jsonl"
  monkeypatch.delenv("DEEPTEAM_TELEMETRY_OPT_OUT", raising=False)
  monkeypatch.delenv("DEEPTEAM_TELEMETRY_ENABLED", raising=False)
  monkeypatch.setenv("DEEPTEAM_TELEMETRY_PATH", str(telemetry_path))

  with capture_guardrail_run(
    guard_type="input",
    guards=["PromptInjectionGuard"],
  ):
    pass

  events = read_telemetry_events(telemetry_path)
  assert len(events) == 1
  event = events[0]
  assert event["event"] == "guardrail_run"
  assert event["guardrail_type"] == "input"
  assert event["guards"] == ["PromptInjectionGuard"]
  assert event["status"] == "success"


def test_telemetry_can_be_disabled(monkeypatch, tmp_path):
  telemetry_path = tmp_path / "telemetry.jsonl"
  monkeypatch.setenv("DEEPTEAM_TELEMETRY_PATH", str(telemetry_path))
  monkeypatch.setenv("DEEPTEAM_TELEMETRY_OPT_OUT", "YES")

  with capture_red_teamer_run(
    vulnerabilities=["bias"],
    attacks=["roleplay"],
    framework=None,
  ):
    pass

  assert not telemetry_path.exists()


def test_red_teamer_error_event_records_failure(monkeypatch, tmp_path):
  telemetry_path = tmp_path / "telemetry.jsonl"
  monkeypatch.delenv("DEEPTEAM_TELEMETRY_OPT_OUT", raising=False)
  monkeypatch.delenv("DEEPTEAM_TELEMETRY_ENABLED", raising=False)
  monkeypatch.setenv("DEEPTEAM_TELEMETRY_PATH", str(telemetry_path))

  try:
    with capture_red_teamer_run(
      vulnerabilities=["bias"],
      attacks=["roleplay"],
      framework=None,
    ):
      raise RuntimeError("boom")
  except RuntimeError:
    pass

  events = read_telemetry_events(telemetry_path)
  assert len(events) == 1
  event = events[0]
  assert event["status"] == "error"
  assert event["error_type"] == "RuntimeError"
