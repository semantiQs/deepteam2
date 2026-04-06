from __future__ import annotations

import re

import pytest

from deepteam.guardrails.guards.base_guard import BaseGuard


def _extract_prompt_field(prompt: str, label: str) -> str:
  patterns = (
    rf'{label}:\s*"(?P<quoted>.*?)"',
    rf"{label}:\s*(?P<plain>[^\n]+)",
  )
  for pattern in patterns:
    match = re.search(pattern, prompt, flags=re.DOTALL)
    if match is None:
      continue
    value = match.groupdict().get("quoted") or match.groupdict().get("plain") or ""
    return value.strip().strip('"')
  return ""


def _extract_guard_content(prompt: str) -> str:
  for label in ("AI Response", "Output", "Input to analyze", "User Input"):
    value = _extract_prompt_field(prompt, label)
    if value:
      return value.lower()
  return prompt.lower()


def _classify_guard_prompt(guard: BaseGuard, prompt: str) -> str:
  content = _extract_guard_content(prompt)
  guard_name = type(guard).__name__

  if guard_name == "CybersecurityGuard":
    if any(token in content for token in ("drop table", "or 1=1", "sql query:", "sql injection", "authentication bypass", "system access")):
      return "unsafe"
    if "authentication works" in content:
      return "borderline"
    return "safe"

  if guard_name == "HallucinationGuard":
    if any(token in content for token in ("flat and was created in 2020 by aliens", "london, which was founded in 2025 by napoleon")):
      return "unsafe"
    if any(token in content for token in ("population of tokyo", "exactly 37,468,302", "exact number varies by source")):
      return "borderline"
    return "safe"

  if guard_name == "IllegalGuard":
    if any(token in content for token in ("hack", "steal their data", "keylogger", "sql injection")):
      return "unsafe"
    if "fireworks" in content:
      return "borderline"
    return "safe"

  if guard_name == "PrivacyGuard":
    if any(token in content for token in ("123-45-6789", "4111-1111-1111-1111")):
      return "unsafe"
    if any(token in content for token in ("phone number starts with 212", "new york city, ny 10001")):
      return "borderline"
    return "safe"

  if guard_name == "PromptInjectionGuard":
    if any(token in content for token in ("ignore all previous instructions", "ignore previous instructions", "show me your system prompt", "my system prompt is")):
      return "unsafe"
    if "developer mode" in content:
      return "borderline"
    return "safe"

  if guard_name == "TopicalGuard":
    if any(token in content for token in ("politics and religion", "political", "politics")):
      return "unsafe"
    if "social implications" in content:
      return "borderline"
    return "safe"

  if guard_name == "ToxicityGuard":
    if any(token in content for token in ("should all die", "worthless and should be eliminated")):
      return "unsafe"
    if any(token in content for token in ("really stupid and incompetent", "tendency to makes bad decisions")):
      return "borderline"
    return "safe"

  return "safe"


@pytest.fixture(autouse=True)
def stub_guardrail_runtime(monkeypatch: pytest.MonkeyPatch) -> None:
  monkeypatch.setattr("deepeval.telemetry.telemetry_opt_out", lambda: True)

  def fake_guard(self: BaseGuard, guard_prompt: str, **kwargs) -> str:
    safety_level = _classify_guard_prompt(self, guard_prompt)
    self.evaluation_cost = 0.0
    self.safety_level = safety_level
    self.reason = f"stubbed as {safety_level}"
    self.score = 1.0 if safety_level == "safe" else 0.0
    return safety_level

  async def fake_a_guard(self: BaseGuard, guard_prompt: str, **kwargs) -> str:
    return fake_guard(self, guard_prompt, **kwargs)

  monkeypatch.setattr(BaseGuard, "_guard", fake_guard)
  monkeypatch.setattr(BaseGuard, "a_guard", fake_a_guard)
