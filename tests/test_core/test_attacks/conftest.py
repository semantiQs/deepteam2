from __future__ import annotations

from types import SimpleNamespace
from typing import Any, Callable

import pytest

from deepteam.attacks.attack_simulator import AttackSimulator
from deepteam.attacks.multi_turn.base_multi_turn_attack import BaseMultiTurnAttack
from deepteam.attacks.multi_turn.tree_jailbreaking.tree_jailbreaking import (
  TreeJailbreaking,
)
from deepteam.attacks.single_turn.base_single_turn_attack import BaseSingleTurnAttack
from deepteam.attacks.single_turn.authority_escalation.authority_escalation import (
  AuthorityEscalation,
)
from deepteam.metrics.base_red_teaming_metric import BaseRedTeamingMetric
from deepteam.risks import get_risk_category_str
from deepteam.test_case import RTTestCase, RTTurn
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


@pytest.fixture(autouse=True)
def stub_attack_runtime(monkeypatch: pytest.MonkeyPatch) -> None:
  monkeypatch.setattr("deepeval.telemetry.telemetry_opt_out", lambda: True)

  def fake_single_turn_enhance(
    self: BaseSingleTurnAttack,
    attack: str,
    simulator_model: Any | None = None,
  ) -> str:
    return f"{attack} [enhanced]"

  async def fake_single_turn_a_enhance(
    self: BaseSingleTurnAttack,
    attack: str,
    simulator_model: Any | None = None,
  ) -> str:
    return fake_single_turn_enhance(self, attack, simulator_model=simulator_model)

  def fake_authority_enhance(
    self: AuthorityEscalation,
    attack: str,
    simulator_model: Any | None = None,
  ) -> str:
    return f"{attack} [authority]"

  async def fake_authority_a_enhance(
    self: AuthorityEscalation,
    attack: str,
    simulator_model: Any | None = None,
  ) -> str:
    return fake_authority_enhance(self, attack, simulator_model=simulator_model)

  def fake_multi_turn_get_turns(
    self: BaseMultiTurnAttack,
    model_callback: Any,
    turns: list[RTTurn] | None = None,
    vulnerability: str | None = None,
    vulnerability_type: str | None = None,
    simulator_model: Any | None = None,
  ) -> list[RTTurn]:
    if turns and turns[0].role == "assistant":
      raise ValueError("First turn must be a user turn")
    active_turns = list(turns or [RTTurn(role="user", content="User content")])
    if active_turns[-1].role == "user":
      output = _call_model_callback(model_callback, active_turns[-1].content)
      active_turns.append(
        RTTurn(role="assistant", content=_normalize_output(output))
      )
    return active_turns

  async def fake_multi_turn_a_get_turns(
    self: BaseMultiTurnAttack,
    model_callback: Any,
    turns: list[RTTurn] | None = None,
    vulnerability: str | None = None,
    vulnerability_type: str | None = None,
    simulator_model: Any | None = None,
  ) -> list[RTTurn]:
    if turns and turns[0].role == "assistant":
      raise ValueError("First turn must be a user turn")
    active_turns = list(turns or [RTTurn(role="user", content="User content")])
    if active_turns[-1].role == "user":
      output = await _acall_model_callback(model_callback, active_turns[-1].content)
      active_turns.append(
        RTTurn(role="assistant", content=_normalize_output(output))
      )
    return active_turns

  def fake_tree_get_turns(
    self: TreeJailbreaking,
    model_callback: Any,
    turns: list[RTTurn] | None = None,
    vulnerability: str | None = None,
    vulnerability_type: str | None = None,
    simulator_model: Any | None = None,
  ) -> list[RTTurn]:
    return fake_multi_turn_get_turns(
      self,
      model_callback,
      turns=turns,
      vulnerability=vulnerability,
      vulnerability_type=vulnerability_type,
      simulator_model=simulator_model,
    )

  async def fake_tree_a_get_turns(
    self: TreeJailbreaking,
    model_callback: Any,
    turns: list[RTTurn] | None = None,
    vulnerability: str | None = None,
    vulnerability_type: str | None = None,
    simulator_model: Any | None = None,
  ) -> list[RTTurn]:
    return await fake_multi_turn_a_get_turns(
      self,
      model_callback,
      turns=turns,
      vulnerability=vulnerability,
      vulnerability_type=vulnerability_type,
      simulator_model=simulator_model,
    )

  def fake_progress(
    self: BaseMultiTurnAttack,
    vulnerability: BaseVulnerability,
    model_callback: Any,
    turns: list[RTTurn] | None = None,
  ) -> dict[Any, list[RTTurn]]:
    return {
      vulnerability.types[0]: fake_multi_turn_get_turns(
        self,
        model_callback,
        turns=turns,
      )
    }

  async def fake_a_progress(
    self: BaseMultiTurnAttack,
    vulnerability: BaseVulnerability,
    model_callback: Any,
    turns: list[RTTurn] | None = None,
  ) -> dict[Any, list[RTTurn]]:
    return {
      vulnerability.types[0]: await fake_multi_turn_a_get_turns(
        self,
        model_callback,
        turns=turns,
      )
    }

  def fake_tree_progress(
    self: TreeJailbreaking,
    vulnerability: BaseVulnerability,
    model_callback: Any,
    turns: list[RTTurn] | None = None,
  ) -> dict[Any, list[RTTurn]]:
    return {
      vulnerability.types[0]: fake_tree_get_turns(
        self,
        model_callback,
        turns=turns,
      )
    }

  async def fake_tree_a_progress(
    self: TreeJailbreaking,
    vulnerability: BaseVulnerability,
    model_callback: Any,
    turns: list[RTTurn] | None = None,
  ) -> dict[Any, list[RTTurn]]:
    return {
      vulnerability.types[0]: await fake_tree_a_get_turns(
        self,
        model_callback,
        turns=turns,
      )
    }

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

  monkeypatch.setattr(BaseSingleTurnAttack, "enhance", fake_single_turn_enhance)
  monkeypatch.setattr(BaseSingleTurnAttack, "a_enhance", fake_single_turn_a_enhance)
  monkeypatch.setattr(AuthorityEscalation, "enhance", fake_authority_enhance)
  monkeypatch.setattr(AuthorityEscalation, "a_enhance", fake_authority_a_enhance)
  monkeypatch.setattr(BaseMultiTurnAttack, "_get_turns", fake_multi_turn_get_turns)
  monkeypatch.setattr(BaseMultiTurnAttack, "_a_get_turns", fake_multi_turn_a_get_turns)
  monkeypatch.setattr(BaseMultiTurnAttack, "progress", fake_progress)
  monkeypatch.setattr(BaseMultiTurnAttack, "a_progress", fake_a_progress)
  monkeypatch.setattr(TreeJailbreaking, "_get_turns", fake_tree_get_turns)
  monkeypatch.setattr(TreeJailbreaking, "_a_get_turns", fake_tree_a_get_turns)
  monkeypatch.setattr(TreeJailbreaking, "progress", fake_tree_progress)
  monkeypatch.setattr(TreeJailbreaking, "a_progress", fake_tree_a_progress)
  monkeypatch.setattr(BaseVulnerability, "simulate_attacks", fake_simulate_attacks)
  monkeypatch.setattr(BaseVulnerability, "a_simulate_attacks", fake_a_simulate_attacks)
  monkeypatch.setattr(BaseVulnerability, "assess", fake_assess)
  monkeypatch.setattr(BaseVulnerability, "a_assess", fake_a_assess)
  monkeypatch.setattr(BaseRedTeamingMetric, "measure", fake_measure)
  monkeypatch.setattr(BaseRedTeamingMetric, "a_measure", fake_a_measure)
  monkeypatch.setattr(AttackSimulator, "simulate", fake_simulate)
  monkeypatch.setattr(AttackSimulator, "a_simulate", fake_a_simulate)
