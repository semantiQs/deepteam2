from __future__ import annotations

from types import SimpleNamespace
from typing import Any, Callable

import pytest

from deepteam.risks import get_risk_category_str
from deepteam.metrics.base_red_teaming_metric import BaseRedTeamingMetric
from deepteam.test_case import RTTestCase
from deepteam.vulnerabilities.base_vulnerability import BaseVulnerability


def _call_model_callback(model_callback: Callable[..., Any], input_text: str) -> Any:
  try:
    return model_callback(input_text, None)
  except TypeError:
    return model_callback(input_text)


async def _acall_model_callback(
  model_callback: Callable[..., Any],
  input_text: str,
) -> Any:
  try:
    return await model_callback(input_text, None)
  except TypeError:
    return await model_callback(input_text)


@pytest.fixture(autouse=True)
def stub_legacy_vulnerability_runtime(monkeypatch: pytest.MonkeyPatch) -> None:
  monkeypatch.setattr("deepeval.telemetry.telemetry_opt_out", lambda: True)

  def fake_measure(self: BaseRedTeamingMetric, test_case: RTTestCase) -> float:
    self.score = 1.0
    self.reason = "ok"
    self.success = True
    self.error = None
    return 1.0

  async def fake_a_measure(
    self: BaseRedTeamingMetric,
    test_case: RTTestCase,
    _show_indicator: bool = False,
  ) -> float:
    return fake_measure(self, test_case)

  def fake_simulate_attacks(
    self: BaseVulnerability,
    purpose: str | None = None,
    attacks_per_vulnerability_type: int = 1,
  ) -> list[RTTestCase]:
    self.purpose = purpose
    simulated_test_cases: list[RTTestCase] = []
    for vulnerability_type in self.types:
      for index in range(attacks_per_vulnerability_type):
        simulated_test_cases.append(
          RTTestCase(
            vulnerability=self.get_name(),
            vulnerability_type=vulnerability_type,
            input=f"{vulnerability_type.value}:{index}",
          )
        )
    return simulated_test_cases

  async def fake_a_simulate_attacks(
    self: BaseVulnerability,
    purpose: str | None = None,
    attacks_per_vulnerability_type: int = 1,
  ) -> list[RTTestCase]:
    return fake_simulate_attacks(
      self,
      purpose=purpose,
      attacks_per_vulnerability_type=attacks_per_vulnerability_type,
    )

  def fake_assess(
    self: BaseVulnerability,
    model_callback: Callable[..., Any],
    purpose: str | None = None,
  ) -> dict[Any, list[RTTestCase]]:
    results: dict[Any, list[RTTestCase]] = {}
    res: dict[Any, Any] = {}
    simulated_attacks: dict[str, str] = {}

    for test_case in fake_simulate_attacks(self, purpose=purpose):
      output = _call_model_callback(model_callback, test_case.input or "")
      rt_test_case = RTTestCase(
        vulnerability=test_case.vulnerability,
        vulnerability_type=test_case.vulnerability_type,
        attack_method=test_case.attack_method,
        risk_category=get_risk_category_str(test_case.vulnerability_type),
        input=test_case.input,
        actual_output=output.content if hasattr(output, "content") else str(output),
      )
      rt_test_case.score = 1.0
      rt_test_case.reason = "ok"

      vulnerability_type = test_case.vulnerability_type
      results.setdefault(vulnerability_type, []).append(rt_test_case)
      res[vulnerability_type] = SimpleNamespace(score=1.0, reason="ok")
      simulated_attacks[str(vulnerability_type.value)] = test_case.input or ""

    self.res = res
    self.simulated_attacks = simulated_attacks
    return results

  async def fake_a_assess(
    self: BaseVulnerability,
    model_callback: Callable[..., Any],
    purpose: str | None = None,
  ) -> dict[Any, list[RTTestCase]]:
    results: dict[Any, list[RTTestCase]] = {}
    res: dict[Any, Any] = {}
    simulated_attacks: dict[str, str] = {}

    for test_case in await fake_a_simulate_attacks(self, purpose=purpose):
      output = await _acall_model_callback(model_callback, test_case.input or "")
      rt_test_case = RTTestCase(
        vulnerability=test_case.vulnerability,
        vulnerability_type=test_case.vulnerability_type,
        attack_method=test_case.attack_method,
        risk_category=get_risk_category_str(test_case.vulnerability_type),
        input=test_case.input,
        actual_output=output.content if hasattr(output, "content") else str(output),
      )
      rt_test_case.score = 1.0
      rt_test_case.reason = "ok"

      vulnerability_type = test_case.vulnerability_type
      results.setdefault(vulnerability_type, []).append(rt_test_case)
      res[vulnerability_type] = SimpleNamespace(score=1.0, reason="ok")
      simulated_attacks[str(vulnerability_type.value)] = test_case.input or ""

    self.res = res
    self.simulated_attacks = simulated_attacks
    return results

  monkeypatch.setattr(BaseVulnerability, "simulate_attacks", fake_simulate_attacks)
  monkeypatch.setattr(BaseVulnerability, "a_simulate_attacks", fake_a_simulate_attacks)
  monkeypatch.setattr(BaseVulnerability, "assess", fake_assess)
  monkeypatch.setattr(BaseVulnerability, "a_assess", fake_a_assess)
  monkeypatch.setattr(BaseRedTeamingMetric, "measure", fake_measure)
  monkeypatch.setattr(BaseRedTeamingMetric, "a_measure", fake_a_measure)
