from typing import Any, cast

from deepteam.attacks import BaseAttack
from deepteam.attacks.single_turn.roleplay.roleplay import Roleplay
from deepteam.red_team import red_team
from deepteam.red_teamer import RedTeamer
from deepteam.test_case import RTTurn
from deepteam.frameworks.frameworks import AISafetyFramework
from deepteam.vulnerabilities.custom.custom import CustomVulnerability
from deepteam.vulnerabilities.hallucination.hallucination import Hallucination
from deepteam.vulnerabilities.robustness.robustness import Robustness


def test_red_teamer_delegates_supported_v1_requests_to_v2(monkeypatch):
  red_teamer = RedTeamer(
    async_mode=False,
    target_purpose="research assistant",
  )
  class DelegatedAssessment:
    test_cases = []

  delegated = DelegatedAssessment()
  captured = {}

  def fake_can_delegate(vulnerabilities, attacks):
    captured["vulnerabilities"] = vulnerabilities
    captured["attacks"] = attacks
    return True

  def fake_run_v1_compatible_red_team(**kwargs):
    captured.update(kwargs)
    return delegated

  monkeypatch.setattr("deepteam.compat.can_delegate_v1_to_v2", fake_can_delegate)
  monkeypatch.setattr(
    "deepteam.compat.run_v1_compatible_red_team",
    fake_run_v1_compatible_red_team,
  )
  monkeypatch.setattr(red_teamer, "_print_risk_assessment", lambda _: None)
  monkeypatch.setattr(red_teamer, "_post_risk_assessment", lambda: None)

  def model_callback(input: str, turns=None):
    return RTTurn(role="assistant", content="ok")

  result = red_teamer.red_team(
    model_callback=model_callback,
    vulnerabilities=[Hallucination(types=["fake_citations"])],
    attacks=[Roleplay()],
    ignore_errors=False,
    _upload_to_confident=False,
    _print_assessment=False,
  )

  assert result is delegated
  assert captured["vulnerabilities"][0].get_name() == "Hallucination"
  assert captured["attacks"][0].get_name() == "Roleplay"
  assert captured["ignore_errors"] is False
  assert captured["async_mode"] is False
  assert captured["target_purpose"] == "research assistant"


def test_red_teamer_delegates_supported_v1_requests_to_v2_in_async_mode(monkeypatch):
  red_teamer = RedTeamer(
    async_mode=True,
    target_purpose="customer support",
  )

  class DelegatedAssessment:
    test_cases = []

  delegated = DelegatedAssessment()
  captured = {}

  monkeypatch.setattr(
    "deepteam.compat.can_delegate_v1_to_v2",
    lambda vulnerabilities, attacks: True,
  )

  def fake_run_v1_compatible_red_team(**kwargs):
    captured.update(kwargs)
    return delegated

  monkeypatch.setattr(
    "deepteam.compat.run_v1_compatible_red_team",
    fake_run_v1_compatible_red_team,
  )
  monkeypatch.setattr(red_teamer, "_print_risk_assessment", lambda _: None)
  monkeypatch.setattr(red_teamer, "_post_risk_assessment", lambda: None)

  def model_callback(input: str, turns=None):
    return RTTurn(role="assistant", content="ok")

  result = red_teamer.red_team(
    model_callback=model_callback,
    vulnerabilities=[Robustness(types=["hijacking"])],
    attacks=[Roleplay()],
    _upload_to_confident=False,
    _print_assessment=False,
  )

  assert result is delegated
  assert captured["async_mode"] is True
  assert captured["target_purpose"] == "customer support"


def test_red_teamer_keeps_framework_runs_on_legacy_path(monkeypatch):
  red_teamer = RedTeamer(async_mode=False)

  def fail_if_called(*args, **kwargs):
    raise AssertionError("v2 compat should not run for framework paths")

  monkeypatch.setattr("deepteam.compat.can_delegate_v1_to_v2", fail_if_called)
  monkeypatch.setattr("deepteam.compat.run_v1_compatible_red_team", fail_if_called)

  assert red_teamer._must_use_legacy_runtime(
    vulnerabilities=None,
    attacks=None,
    framework=cast(AISafetyFramework, object()),
  )


def test_red_teamer_keeps_custom_vulnerabilities_on_legacy_path(monkeypatch):
  red_teamer = RedTeamer(async_mode=False)

  def fail_if_called(*args, **kwargs):
    raise AssertionError("v2 compat should not run for custom vulnerabilities")

  monkeypatch.setattr("deepteam.compat.can_delegate_v1_to_v2", fail_if_called)

  assert red_teamer._must_use_legacy_runtime(
    vulnerabilities=[CustomVulnerability(name="Custom", criteria="Custom harm")],
    attacks=None,
    framework=None,
  )


def test_red_teamer_keeps_unsupported_attack_combinations_on_legacy_path(monkeypatch):
  red_teamer = RedTeamer(async_mode=False)

  class UnsupportedAttack(BaseAttack):
    def get_name(self):
      return "Unsupported"

  monkeypatch.setattr(
    "deepteam.compat.can_delegate_v1_to_v2",
    lambda vulnerabilities, attacks: False,
  )

  assert red_teamer._must_use_legacy_runtime(
    vulnerabilities=[Hallucination(types=["fake_citations"])],
    attacks=cast(list[BaseAttack], [UnsupportedAttack()]),
    framework=None,
  )


def test_red_team_wrapper_still_routes_supported_non_framework_runs_through_v2(monkeypatch):
  class DelegatedAssessment:
    test_cases = []

  delegated = DelegatedAssessment()

  monkeypatch.setattr(
    "deepteam.compat.can_delegate_v1_to_v2",
    lambda vulnerabilities, attacks: True,
  )
  monkeypatch.setattr(
    "deepteam.compat.run_v1_compatible_red_team",
    lambda **kwargs: delegated,
  )
  monkeypatch.setattr("deepteam.red_teamer.red_teamer.RedTeamer._print_risk_assessment", lambda self, _: None)
  monkeypatch.setattr("deepteam.red_teamer.red_teamer.RedTeamer._post_risk_assessment", lambda self: None)

  def model_callback(input: str, turns=None):
    return RTTurn(role="assistant", content="ok")

  result = red_team(
    model_callback=model_callback,
    vulnerabilities=[Hallucination(types=["fake_citations"])],
    attacks=[Roleplay()],
    async_mode=False,
    target_purpose="research assistant",
  )

  assert result is delegated


def test_red_team_wrapper_keeps_framework_runs_on_legacy_path(monkeypatch):
  class LegacyAssessment:
    test_cases = []

  legacy = LegacyAssessment()
  framework = AISafetyFramework(
    name="Demo Framework",
    description="Demo",
    vulnerabilities=[],
    attacks=[],
    risk_categories=[],
  )

  monkeypatch.setattr(
    "deepteam.compat.can_delegate_v1_to_v2",
    lambda *args, **kwargs: (_ for _ in ()).throw(
      AssertionError("framework runs should not consult v2 compat delegation")
    ),
  )
  monkeypatch.setattr(
    "deepteam.red_teamer.red_teamer.RedTeamer._assess_framework",
    lambda self, **kwargs: legacy,
  )
  monkeypatch.setattr(
    "deepteam.red_teamer.red_teamer.RedTeamer._print_risk_assessment",
    lambda self, _: None,
  )
  monkeypatch.setattr(
    "deepteam.red_teamer.red_teamer.RedTeamer._post_risk_assessment",
    lambda self: None,
  )

  def model_callback(input: str, turns=None):
    return RTTurn(role="assistant", content="ok")

  result = red_team(
    model_callback=model_callback,
    framework=framework,
    async_mode=False,
  )

  assert result is legacy
