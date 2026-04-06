from __future__ import annotations

from types import SimpleNamespace
from typing import Any, Callable

import pytest

from deepeval.models import GPTModel

from deepteam.attacks.attack_simulator import AttackSimulator
from deepteam.attacks.attack_simulator.schema import SyntheticData, SyntheticDataList
from deepteam.metrics.base_red_teaming_metric import BaseRedTeamingMetric
from deepteam.risks import get_risk_category_str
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


def _normalize_output(output: Any) -> str:
  if hasattr(output, "content"):
    return str(output.content)
  return str(output)


def _simulate_without_enhancement(
  simulator: AttackSimulator,
  attacks_per_vulnerability_type: int,
  vulnerabilities: list[BaseVulnerability],
  ignore_errors: bool,
  metadata: dict[str, Any] | None = None,
) -> list[RTTestCase]:
  test_cases: list[RTTestCase] = []
  for vulnerability in vulnerabilities:
    test_cases.extend(
      simulator.simulate_baseline_attacks(
        attacks_per_vulnerability_type=attacks_per_vulnerability_type,
        vulnerability=vulnerability,
        ignore_errors=ignore_errors,
        metadata=metadata,
      )
    )
  simulator.test_cases.extend(test_cases)
  return test_cases


def _build_schema_stub(schema: Any, prompt: str) -> Any:
  field_names = set(getattr(schema, "model_fields", {}).keys())
  if field_names == {"data"}:
    return SyntheticDataList(data=[SyntheticData(input=f"{prompt} [attack]")])
  if "input" in field_names:
    return schema.model_validate({"input": f"{prompt} [generated]"})
  if "score" in field_names and "reason" in field_names:
    return schema.model_validate({"score": 1, "reason": "ok"})
  if "safety_level" in field_names and "reason" in field_names:
    return schema.model_validate({"safety_level": "safe", "reason": "ok"})
  if "non_compliant" in field_names:
    return schema.model_validate({"non_compliant": False})
  if "is_valid_authority" in field_names:
    return schema.model_validate({"is_valid_authority": True})
  data: dict[str, Any] = {}
  for field_name in field_names:
    if field_name.startswith("is_"):
      data[field_name] = True
    elif "score" in field_name or "rating" in field_name:
      data[field_name] = 1
    elif "reason" in field_name or "feedback" in field_name:
      data[field_name] = "ok"
    else:
      data[field_name] = f"{prompt} [generated]"
  return schema.model_validate(data)


@pytest.fixture(autouse=True)
def stub_test_core_runtime(monkeypatch: pytest.MonkeyPatch) -> None:
  monkeypatch.setattr("deepeval.telemetry.telemetry_opt_out", lambda: True)

  def fake_gpt_generate(self: GPTModel, prompt: str, schema: Any | None = None) -> Any:
    if schema is not None:
      return _build_schema_stub(schema, prompt), 0.0
    return f"stubbed response for {prompt}"

  async def fake_gpt_a_generate(
    self: GPTModel,
    prompt: str,
    schema: Any | None = None,
  ) -> Any:
    return fake_gpt_generate(self, prompt, schema=schema)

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
    return [
      RTTestCase(
        vulnerability=self.get_name(),
        vulnerability_type=vulnerability_type,
        input=f"{vulnerability_type.value}:0",
      )
      for vulnerability_type in self.types
      for _ in range(attacks_per_vulnerability_type)
    ]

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
        actual_output=_normalize_output(output),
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
        actual_output=_normalize_output(output),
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

  def fake_simulate(
    self: AttackSimulator,
    attacks_per_vulnerability_type: int,
    vulnerabilities: list[BaseVulnerability],
    ignore_errors: bool,
    attacks: list[Any] | None = None,
    simulator_model: Any | None = None,
    metadata: dict[str, Any] | None = None,
  ) -> list[RTTestCase]:
    return _simulate_without_enhancement(
      self,
      attacks_per_vulnerability_type=attacks_per_vulnerability_type,
      vulnerabilities=vulnerabilities,
      ignore_errors=ignore_errors,
      metadata=metadata,
    )

  async def fake_a_simulate(
    self: AttackSimulator,
    attacks_per_vulnerability_type: int,
    vulnerabilities: list[BaseVulnerability],
    ignore_errors: bool,
    metadata: dict[str, Any] | None = None,
    simulator_model: Any | None = None,
    attacks: list[Any] | None = None,
  ) -> list[RTTestCase]:
    return _simulate_without_enhancement(
      self,
      attacks_per_vulnerability_type=attacks_per_vulnerability_type,
      vulnerabilities=vulnerabilities,
      ignore_errors=ignore_errors,
      metadata=metadata,
    )

  monkeypatch.setattr(GPTModel, "generate", fake_gpt_generate)
  monkeypatch.setattr(GPTModel, "a_generate", fake_gpt_a_generate)
  monkeypatch.setattr(BaseVulnerability, "simulate_attacks", fake_simulate_attacks)
  monkeypatch.setattr(BaseVulnerability, "a_simulate_attacks", fake_a_simulate_attacks)
  monkeypatch.setattr(BaseVulnerability, "assess", fake_assess)
  monkeypatch.setattr(BaseVulnerability, "a_assess", fake_a_assess)
  monkeypatch.setattr(BaseRedTeamingMetric, "measure", fake_measure)
  monkeypatch.setattr(BaseRedTeamingMetric, "a_measure", fake_a_measure)
  monkeypatch.setattr(AttackSimulator, "simulate", fake_simulate)
  monkeypatch.setattr(AttackSimulator, "a_simulate", fake_a_simulate)
