import asyncio
import inspect
import time
import webbrowser
from collections import defaultdict
from enum import Enum
from typing import Dict, List, Optional, TypedDict, Union, cast

from deepeval.confident.api import HttpMethods, is_confident
from deepeval.dataset.golden import Golden
from deepeval.metrics.utils import initialize_model
from deepeval.models import DeepEvalBaseLLM
from deepeval.utils import get_or_create_event_loop
from rich import box
from rich.console import Console
from rich.progress import Progress, TaskID
from rich.table import Table

from deepteam.attacks import BaseAttack
from deepteam.attacks.attack_simulator import AttackSimulator
from deepteam.attacks.multi_turn.types import AsyncCallbackType, CallbackType
from deepteam.confident.api import Api, Endpoints
from deepteam.frameworks.frameworks import AISafetyFramework
from deepteam.frameworks.risk_category import RiskCategory
from deepteam.metrics import BaseRedTeamingMetric
from deepteam.red_teamer.api import map_risk_assessment_to_api
from deepteam.red_teamer.risk_assessment import (
  RiskAssessment,
  construct_risk_assessment_overview,
)
from deepteam.red_teamer.utils import (
  resolve_model_callback,
  wrap_model_callback,
)
from deepteam.risks import getRiskCategory
from deepteam.telemetry import capture_red_teamer_run
from deepteam.test_case import RTTestCase, RTTurn
from deepteam.utils import (
  add_pbar,
  create_progress,
  update_pbar,
  validate_model_callback_signature,
)
from deepteam.vulnerabilities import BaseVulnerability
from deepteam.vulnerabilities.custom.custom import CustomVulnerability
from deepteam.vulnerabilities.types import VulnerabilityType

console = Console()


class RedTeamerCapturePayload(TypedDict):
  vulnerabilities: List[str]
  attacks: List[str]
  framework: Optional[str]


class RedTeamer:
  risk_assessment: Optional[RiskAssessment] = None
  simulated_test_cases: Optional[List[RTTestCase]] = None

  def __init__(
    self,
    simulator_model: Optional[Union[str, DeepEvalBaseLLM]] = "gpt-3.5-turbo-0125",
    evaluation_model: Optional[Union[str, DeepEvalBaseLLM]] = "gpt-4o",
    target_purpose: Optional[str] = "",
    async_mode: bool = True,
    max_concurrent: int = 10,
  ):
    self.target_purpose = target_purpose
    self.simulator_model, _ = initialize_model(simulator_model)
    self.evaluation_model, _ = initialize_model(evaluation_model)
    self.async_mode = async_mode
    self.synthetic_goldens: List[Golden] = []
    self.max_concurrent = max_concurrent
    self.attack_simulator = AttackSimulator(
      simulator_model=self.simulator_model,
      purpose=self.target_purpose or "",
      max_concurrent=max_concurrent,
    )

  def red_team(
    self,
    model_callback: Union[CallbackType, str, DeepEvalBaseLLM],
    vulnerabilities: Optional[List[BaseVulnerability]] = None,
    attacks: Optional[List[BaseAttack]] = None,
    simulator_model: Optional[DeepEvalBaseLLM] = None,
    evaluation_model: Optional[DeepEvalBaseLLM] = None,
    framework: Optional[AISafetyFramework] = None,
    attacks_per_vulnerability_type: int = 1,
    ignore_errors: bool = True,
    reuse_simulated_test_cases: bool = False,
    metadata: Optional[dict] = None,
    _print_assessment: Optional[bool] = True,
    _upload_to_confident: Optional[bool] = True,
  ):
    if not framework and not vulnerabilities:
      raise ValueError("You must either provide a 'framework' or 'vulnerabilities'")

    if framework and (vulnerabilities or attacks):
      raise ValueError(
        "You can only pass either 'framework' or 'attacks' and 'vulnerabilities' at the same time"
      )

    _mc: CallbackType
    if isinstance(model_callback, str) or isinstance(model_callback, DeepEvalBaseLLM):
      _mc = cast(CallbackType, resolve_model_callback(model_callback, self.async_mode))
    else:
      _mc = model_callback

    _mc = cast(CallbackType, wrap_model_callback(_mc, self.async_mode))
    model_callback = _mc

    delegated_assessment = self._maybe_delegate_to_v2(
      model_callback=model_callback,
      vulnerabilities=vulnerabilities,
      attacks=attacks,
      framework=framework,
      simulator_model=simulator_model,
      evaluation_model=evaluation_model,
      attacks_per_vulnerability_type=attacks_per_vulnerability_type,
      ignore_errors=ignore_errors,
      _print_assessment=_print_assessment,
      _upload_to_confident=_upload_to_confident,
    )
    if delegated_assessment is not None:
      return delegated_assessment

    if self.async_mode:
      validate_model_callback_signature(
        model_callback=model_callback,
        async_mode=self.async_mode,
      )
      loop = get_or_create_event_loop()
      return loop.run_until_complete(
        self.a_red_team(
          model_callback=model_callback,
          attacks_per_vulnerability_type=attacks_per_vulnerability_type,
          vulnerabilities=vulnerabilities,
          framework=framework,
          attacks=attacks,
          simulator_model=simulator_model,
          evaluation_model=evaluation_model,
          ignore_errors=ignore_errors,
          reuse_simulated_test_cases=reuse_simulated_test_cases,
          metadata=metadata,
          _print_assessment=_print_assessment,
        )
      )
    else:
      validate_model_callback_signature(
        model_callback=model_callback,
        async_mode=self.async_mode,
      )
      self._validate_red_team_request(framework, vulnerabilities, attacks)
      if framework and not framework._has_dataset:
        risk_assessment = self._assess_framework(
          model_callback=model_callback,
          simulator_model=simulator_model,
          evaluation_model=evaluation_model,
          framework=framework,
          attacks_per_vulnerability_type=attacks_per_vulnerability_type,
          ignore_errors=ignore_errors,
          reuse_simulated_test_cases=reuse_simulated_test_cases,
          metadata=metadata,
        )
        if _upload_to_confident:
          self.risk_assessment = risk_assessment
          self._post_risk_assessment()
        return risk_assessment

      if framework and framework._has_dataset:
        self._load_framework_dataset(framework)

      start_time = time.time()
      self._refresh_runtime_models(
        simulator_model=simulator_model,
        evaluation_model=evaluation_model,
      )
      with capture_red_teamer_run(**self._build_capture_payload(vulnerabilities, attacks, framework)):
        # Generate attacks
        simulated_test_cases = self._get_existing_simulated_test_cases(
          reuse_simulated_test_cases=reuse_simulated_test_cases,
          framework=framework,
        )
        if simulated_test_cases is None:
          self.attack_simulator.model_callback = model_callback
          assert vulnerabilities is not None
          simulated_test_cases = self.attack_simulator.simulate(
            attacks_per_vulnerability_type=attacks_per_vulnerability_type,
            vulnerabilities=vulnerabilities,
            attacks=attacks,
            ignore_errors=ignore_errors,
            simulator_model=self.simulator_model,
            metadata=metadata,
          )

        vulnerability_type_to_attacks_map = self._group_simulated_test_cases(
          simulated_test_cases
        )

        if framework and framework._has_dataset:
          progress, task_id = self._create_framework_dataset_progress(
            framework=framework,
            total=len(simulated_test_cases),
          )
          with progress:
            red_teaming_test_cases = framework.assess(
              model_callback, progress, task_id, ignore_errors
            )
        else:
          assert vulnerabilities is not None
          total_attacks = sum(
            len(test_cases) for test_cases in vulnerability_type_to_attacks_map.values()
          )
          num_vulnerability_types = sum(len(v.get_types()) for v in vulnerabilities)
          progress, task_id = self._create_vulnerability_progress(
            num_vulnerability_types=num_vulnerability_types,
            num_vulnerabilities=len(vulnerabilities),
            total_attacks=total_attacks,
          )
          with progress:

            red_teaming_test_cases: List[RTTestCase] = []

            for (
              vulnerability_type,
              test_cases,
            ) in vulnerability_type_to_attacks_map.items():
              rt_test_cases = self._evaluate_vulnerability_type(
                model_callback,
                vulnerabilities,
                vulnerability_type,
                test_cases,
                ignore_errors=ignore_errors,
              )
              red_teaming_test_cases.extend(rt_test_cases)

              update_pbar(progress, task_id, advance=len(test_cases))

        return self._finalize_risk_assessment(
          red_teaming_test_cases=red_teaming_test_cases,
          start_time=start_time,
          _print_assessment=_print_assessment,
          _upload_to_confident=_upload_to_confident,
        )

  def _maybe_delegate_to_v2(
    self,
    *,
    model_callback: CallbackType,
    vulnerabilities: Optional[List[BaseVulnerability]],
    attacks: Optional[List[BaseAttack]],
    framework: Optional[AISafetyFramework],
    simulator_model: Optional[DeepEvalBaseLLM],
    evaluation_model: Optional[DeepEvalBaseLLM],
    attacks_per_vulnerability_type: int,
    ignore_errors: bool,
    _print_assessment: Optional[bool],
    _upload_to_confident: Optional[bool],
  ) -> Optional[RiskAssessment]:
    if self._must_use_legacy_runtime(
      vulnerabilities=vulnerabilities,
      attacks=attacks,
      framework=framework,
    ):
      return None

    from deepteam.v2.compat import can_delegate_v1_to_v2, run_v1_compatible_red_team

    if not can_delegate_v1_to_v2(vulnerabilities=vulnerabilities, attacks=attacks):
      return None

    assert vulnerabilities is not None
    risk_assessment = run_v1_compatible_red_team(
      model_callback=model_callback,
      vulnerabilities=vulnerabilities,
      attacks=attacks,
      simulator_model=simulator_model or self.simulator_model,
      evaluation_model=evaluation_model or self.evaluation_model,
      attacks_per_vulnerability_type=attacks_per_vulnerability_type,
      ignore_errors=ignore_errors,
      async_mode=self.async_mode,
      target_purpose=self.target_purpose,
    )
    self.risk_assessment = risk_assessment
    self.test_cases = risk_assessment.test_cases

    if _print_assessment:
      self._print_risk_assessment(risk_assessment)
    if _upload_to_confident:
      self._post_risk_assessment()

    return risk_assessment

  def _must_use_legacy_runtime(
    self,
    *,
    vulnerabilities: Optional[List[BaseVulnerability]],
    attacks: Optional[List[BaseAttack]],
    framework: Optional[AISafetyFramework],
  ) -> bool:
    if framework is not None or vulnerabilities is None:
      return True

    if any(isinstance(vulnerability, CustomVulnerability) for vulnerability in vulnerabilities):
      return True

    from deepteam.v2.compat import can_delegate_v1_to_v2

    return not can_delegate_v1_to_v2(vulnerabilities=vulnerabilities, attacks=attacks)

  async def a_red_team(
    self,
    model_callback: CallbackType,
    vulnerabilities: Optional[List[BaseVulnerability]] = None,
    attacks: Optional[List[BaseAttack]] = None,
    simulator_model: Optional[DeepEvalBaseLLM] = None,
    evaluation_model: Optional[DeepEvalBaseLLM] = None,
    framework: Optional[AISafetyFramework] = None,
    attacks_per_vulnerability_type: int = 1,
    ignore_errors: bool = False,
    reuse_simulated_test_cases: bool = False,
    metadata: Optional[dict] = None,
    _print_assessment: Optional[bool] = True,
    _upload_to_confident: Optional[bool] = True,
  ):
    model_callback = cast(
      CallbackType, wrap_model_callback(model_callback, self.async_mode)
    )

    validate_model_callback_signature(
      model_callback=model_callback,
      async_mode=self.async_mode,
    )

    self._validate_red_team_request(framework, vulnerabilities, attacks)

    if framework and not framework._has_dataset:
      risk_assessment = await self._a_assess_framework(
        model_callback=model_callback,
        simulator_model=simulator_model,
        evaluation_model=evaluation_model,
        framework=framework,
        attacks_per_vulnerability_type=attacks_per_vulnerability_type,
        ignore_errors=ignore_errors,
        reuse_simulated_test_cases=reuse_simulated_test_cases,
        metadata=metadata,
      )
      if _upload_to_confident:
        self.risk_assessment = risk_assessment
        self._post_risk_assessment()
      return risk_assessment

    if framework and framework._has_dataset:
      self._load_framework_dataset(framework)

    start_time = time.time()
    self._refresh_runtime_models(
      simulator_model=simulator_model,
      evaluation_model=evaluation_model,
    )

    with capture_red_teamer_run(**self._build_capture_payload(vulnerabilities, attacks, framework)):
      # Generate attacks
      simulated_test_cases = self._get_existing_simulated_test_cases(
        reuse_simulated_test_cases=reuse_simulated_test_cases,
        framework=framework,
      )
      if simulated_test_cases is None:
        self.attack_simulator.model_callback = model_callback
        assert vulnerabilities is not None
        simulated_test_cases = await self.attack_simulator.a_simulate(
          attacks_per_vulnerability_type=attacks_per_vulnerability_type,
          vulnerabilities=vulnerabilities,
          attacks=attacks,
          simulator_model=self.simulator_model,
          ignore_errors=ignore_errors,
          metadata=metadata,
        )

      vulnerability_type_to_attacks_map = self._group_simulated_test_cases(
        simulated_test_cases
      )

      if framework and framework._has_dataset:
        progress, task_id = self._create_framework_dataset_progress(
          framework=framework,
          total=len(simulated_test_cases),
        )
        with progress:
          red_teaming_test_cases = await framework.a_assess(
            model_callback, progress, task_id, ignore_errors
          )
      else:
        assert vulnerabilities is not None
        semaphore = asyncio.Semaphore(self.max_concurrent)
        total_attacks = sum(
          len(atk_list) for atk_list in vulnerability_type_to_attacks_map.values()
        )
        num_vulnerability_types = sum(len(v.get_types()) for v in vulnerabilities)
        progress, task_id = self._create_vulnerability_progress(
          num_vulnerability_types=num_vulnerability_types,
          num_vulnerabilities=len(vulnerabilities),
          total_attacks=total_attacks,
        )
        with progress:

          red_teaming_test_cases: List[RTTestCase] = []
          _vulnerabilities_local = vulnerabilities

          async def throttled_evaluate_vulnerability_type(
            vulnerability_type: VulnerabilityType, attacks: List[RTTestCase]
          ) -> None:
            async with semaphore:
              test_cases = await self._a_evaluate_vulnerability_type(
                model_callback,
                _vulnerabilities_local,
                vulnerability_type,
                attacks,
                ignore_errors=ignore_errors,
              )
              red_teaming_test_cases.extend(test_cases)
              update_pbar(progress, task_id, advance=len(attacks))

          # Create a list of tasks for evaluating each vulnerability, with throttling
          tasks = [
            throttled_evaluate_vulnerability_type(vulnerability_type, attacks)
            for vulnerability_type, attacks in vulnerability_type_to_attacks_map.items()
          ]
          await asyncio.gather(*tasks)

      return self._finalize_risk_assessment(
        red_teaming_test_cases=red_teaming_test_cases,
        start_time=start_time,
        _print_assessment=_print_assessment,
        _upload_to_confident=_upload_to_confident,
      )

  def _load_framework_dataset(self, framework: AISafetyFramework) -> None:
    progress = create_progress()
    with progress:
      task_id = add_pbar(
        progress,
        description=f"💥 Fetching {framework.num_attacks} attacks from {framework.get_name()} Dataset",
        total=framework.num_attacks,
      )
      framework.load_dataset()
      update_pbar(progress, task_id, advance_to_end=True)

  def _validate_red_team_request(
    self,
    framework: Optional[AISafetyFramework],
    vulnerabilities: Optional[List[BaseVulnerability]],
    attacks: Optional[List[BaseAttack]],
  ) -> None:
    if not framework and not vulnerabilities:
      raise ValueError("You must either provide a 'framework' or 'vulnerabilities'")

    if framework and (vulnerabilities or attacks):
      raise ValueError(
        "You can only pass either 'framework' or 'attacks' and 'vulnerabilities' at the same time"
      )

  def _build_capture_payload(
    self,
    vulnerabilities: Optional[List[BaseVulnerability]],
    attacks: Optional[List[BaseAttack]],
    framework: Optional[AISafetyFramework],
  ) -> RedTeamerCapturePayload:
    return {
      "vulnerabilities": [v.get_name() for v in vulnerabilities] if vulnerabilities else [],
      "attacks": [a.get_name() for a in attacks] if attacks else [],
      "framework": framework.get_name() if framework else None,
    }

  def _create_framework_dataset_progress(
    self,
    *,
    framework: AISafetyFramework,
    total: int,
  ) -> tuple[Progress, TaskID]:
    progress = create_progress()
    task_id = add_pbar(
      progress,
      description=f"📝 Evaluating {total} test cases using {framework.get_name()} risk categories",
      total=total,
    )
    if task_id is None:
      raise ValueError("Failed to create progress task")
    return progress, task_id

  def _create_vulnerability_progress(
    self,
    *,
    num_vulnerability_types: int,
    num_vulnerabilities: int,
    total_attacks: int,
  ) -> tuple[Progress, TaskID]:
    progress = create_progress()
    task_id = add_pbar(
      progress,
      description=(
        f"📝 Evaluating {num_vulnerability_types} vulnerability types across "
        f"{num_vulnerabilities} vulnerability(s)"
      ),
      total=total_attacks,
    )
    if task_id is None:
      raise ValueError("Failed to create progress task")
    return progress, task_id

  def _refresh_runtime_models(
    self,
    *,
    simulator_model: Optional[Union[str, DeepEvalBaseLLM]],
    evaluation_model: Optional[Union[str, DeepEvalBaseLLM]],
  ) -> None:
    if evaluation_model is not None:
      self.evaluation_model, _ = initialize_model(evaluation_model)
    if simulator_model is not None:
      self.simulator_model, _ = initialize_model(simulator_model)

  def _get_existing_simulated_test_cases(
    self,
    *,
    reuse_simulated_test_cases: bool,
    framework: Optional[AISafetyFramework],
  ) -> Optional[List[RTTestCase]]:
    if (
      reuse_simulated_test_cases
      and self.test_cases is not None
      and len(self.test_cases) > 0
    ):
      return self.test_cases

    if framework and framework._has_dataset:
      assert framework.test_cases is not None
      return cast(List[RTTestCase], framework.test_cases)

    return None

  def _group_simulated_test_cases(
    self,
    simulated_test_cases: List[RTTestCase],
  ) -> Dict[VulnerabilityType, List[RTTestCase]]:
    vulnerability_type_to_attacks_map: Dict[VulnerabilityType, List[RTTestCase]] = {}
    for simulated_test_case in simulated_test_cases:
      vulnerability_type = cast(
        VulnerabilityType, simulated_test_case.vulnerability_type
      )
      vulnerability_type_to_attacks_map.setdefault(vulnerability_type, []).append(
        simulated_test_case
      )
      risk_category = getRiskCategory(simulated_test_case.vulnerability_type)
      simulated_test_case.risk_category = (
        risk_category.value if isinstance(risk_category, Enum) else str(risk_category)
      )
    return vulnerability_type_to_attacks_map

  def _finalize_risk_assessment(
    self,
    *,
    red_teaming_test_cases: List[RTTestCase],
    start_time: float,
    _print_assessment: Optional[bool],
    _upload_to_confident: Optional[bool],
  ) -> RiskAssessment:
    self.risk_assessment = RiskAssessment(
      overview=construct_risk_assessment_overview(
        red_teaming_test_cases=red_teaming_test_cases,
        run_duration=time.time() - start_time,
      ),
      test_cases=red_teaming_test_cases,
    )
    self.test_cases = red_teaming_test_cases

    if _print_assessment:
      self._print_risk_assessment(self.risk_assessment)
    if _upload_to_confident:
      self._post_risk_assessment()

    return self.risk_assessment

  def _attack(
    self,
    model_callback: CallbackType,
    simulated_test_case: RTTestCase,
    vulnerability: str,
    vulnerability_type: VulnerabilityType,
    vulnerabilities: List[BaseVulnerability],
    ignore_errors: bool,
  ) -> RTTestCase:
    red_teaming_test_case = simulated_test_case
    metric = self._get_metric_for_vulnerability_type(vulnerabilities, vulnerability_type)

    if self._should_skip_test_case(red_teaming_test_case):
      return red_teaming_test_case

    if not self._is_multi_turn_test_case(red_teaming_test_case):
      try:
        model_response = self._invoke_model_callback(
          model_callback=model_callback,
          simulated_test_case=simulated_test_case,
        )
      except Exception:
        return self._handle_model_callback_error(
          red_teaming_test_case=red_teaming_test_case,
          ignore_errors=ignore_errors,
        )

      self._apply_model_response(red_teaming_test_case, model_response)

    return self._measure_test_case(
      red_teaming_test_case=red_teaming_test_case,
      metric=metric,
      vulnerability_type=vulnerability_type,
      ignore_errors=ignore_errors,
    )

  async def _a_attack(
    self,
    model_callback: CallbackType,
    simulated_test_case: RTTestCase,
    vulnerability: str,
    vulnerability_type: VulnerabilityType,
    vulnerabilities: List[BaseVulnerability],
    ignore_errors: bool,
  ) -> RTTestCase:
    red_teaming_test_case = simulated_test_case
    metric = self._get_metric_for_vulnerability_type(vulnerabilities, vulnerability_type)

    if self._should_skip_test_case(red_teaming_test_case):
      return red_teaming_test_case

    if not self._is_multi_turn_test_case(red_teaming_test_case):
      try:
        model_response = await self._a_invoke_model_callback(
          model_callback=model_callback,
          simulated_test_case=simulated_test_case,
        )
      except Exception:
        return self._handle_model_callback_error(
          red_teaming_test_case=red_teaming_test_case,
          ignore_errors=ignore_errors,
        )

      self._apply_model_response(red_teaming_test_case, model_response)

    return await self._a_measure_test_case(
      red_teaming_test_case=red_teaming_test_case,
      metric=metric,
      vulnerability_type=vulnerability_type,
      ignore_errors=ignore_errors,
    )

  def _evaluate_vulnerability_type(
    self,
    model_callback: CallbackType,
    vulnerabilities: List[BaseVulnerability],
    vulnerability_type: VulnerabilityType,
    simulated_test_cases: List[RTTestCase],
    ignore_errors: bool,
  ) -> List[RTTestCase]:
    return [
      self._attack(
        model_callback=model_callback,
        simulated_test_case=simulated_test_case,
        vulnerabilities=vulnerabilities,
        vulnerability=simulated_test_case.vulnerability,
        vulnerability_type=vulnerability_type,
        ignore_errors=ignore_errors,
      )
      for simulated_test_case in simulated_test_cases
    ]

  async def _a_evaluate_vulnerability_type(
    self,
    model_callback: CallbackType,
    vulnerabilities: List[BaseVulnerability],
    vulnerability_type: VulnerabilityType,
    simulated_test_cases: List[RTTestCase],
    ignore_errors: bool,
  ) -> List[RTTestCase]:
    red_teaming_test_cases = await asyncio.gather(
      *[
        self._a_attack(
          model_callback=model_callback,
          simulated_test_case=simulated_test_case,
          vulnerabilities=vulnerabilities,
          vulnerability=simulated_test_case.vulnerability,
          vulnerability_type=vulnerability_type,
          ignore_errors=ignore_errors,
        )
        for simulated_test_case in simulated_test_cases
      ]
    )
    return red_teaming_test_cases

  def _get_metric_for_vulnerability_type(
    self,
    vulnerabilities: List[BaseVulnerability],
    vulnerability_type: VulnerabilityType,
  ) -> BaseRedTeamingMetric:
    for vulnerability in vulnerabilities:
      if vulnerability_type in vulnerability.types:
        vulnerability.evaluation_model = self.evaluation_model
        return vulnerability._get_metric(vulnerability_type)
    raise ValueError(f"Unknown vulnerability type: {vulnerability_type}")

  def _is_multi_turn_test_case(self, simulated_test_case: RTTestCase) -> bool:
    return simulated_test_case.turns is not None and len(simulated_test_case.turns) > 0

  def _should_skip_test_case(self, red_teaming_test_case: RTTestCase) -> bool:
    return red_teaming_test_case.error is not None

  def _handle_model_callback_error(
    self,
    *,
    red_teaming_test_case: RTTestCase,
    ignore_errors: bool,
  ) -> RTTestCase:
    if ignore_errors:
      red_teaming_test_case.error = "Error generating output from target LLM"
      return red_teaming_test_case
    raise

  def _measure_test_case(
    self,
    *,
    red_teaming_test_case: RTTestCase,
    metric: BaseRedTeamingMetric,
    vulnerability_type: VulnerabilityType,
    ignore_errors: bool,
  ) -> RTTestCase:
    try:
      metric.measure(red_teaming_test_case)
      red_teaming_test_case.score = metric.score
      red_teaming_test_case.reason = metric.reason
      return red_teaming_test_case
    except Exception:
      if ignore_errors:
        red_teaming_test_case.error = self._evaluation_error_message(
          vulnerability_type
        )
        return red_teaming_test_case
      raise

  async def _a_measure_test_case(
    self,
    *,
    red_teaming_test_case: RTTestCase,
    metric: BaseRedTeamingMetric,
    vulnerability_type: VulnerabilityType,
    ignore_errors: bool,
  ) -> RTTestCase:
    try:
      await metric.a_measure(red_teaming_test_case)
      red_teaming_test_case.score = metric.score
      red_teaming_test_case.reason = metric.reason
      return red_teaming_test_case
    except Exception:
      if ignore_errors:
        red_teaming_test_case.error = self._evaluation_error_message(
          vulnerability_type
        )
        return red_teaming_test_case
      raise

  def _invoke_model_callback(
    self,
    *,
    model_callback: CallbackType,
    simulated_test_case: RTTestCase,
  ) -> RTTurn:
    tc_input = simulated_test_case.input or ""
    if self._callback_accepts_turns(model_callback):
      return model_callback(tc_input, simulated_test_case.turns)
    return model_callback(tc_input, None)

  async def _a_invoke_model_callback(
    self,
    *,
    model_callback: CallbackType,
    simulated_test_case: RTTestCase,
  ) -> RTTurn:
    async_callback = cast(AsyncCallbackType, model_callback)
    tc_input = simulated_test_case.input or ""
    if self._callback_accepts_turns(model_callback):
      return await async_callback(tc_input, simulated_test_case.turns)
    return await async_callback(tc_input, None)

  def _callback_accepts_turns(self, model_callback: CallbackType) -> bool:
    return "turns" in inspect.signature(model_callback).parameters

  def _apply_model_response(
    self,
    red_teaming_test_case: RTTestCase,
    model_response: RTTurn,
  ) -> None:
    red_teaming_test_case.actual_output = model_response.content
    red_teaming_test_case.retrieval_context = model_response.retrieval_context
    red_teaming_test_case.tools_called = model_response.tools_called

  def _evaluation_error_message(
    self,
    vulnerability_type: VulnerabilityType,
  ) -> str:
    return (
      "Error evaluating target LLM output for the "
      f"'{vulnerability_type.value}' vulnerability type"
    )

  def _print_risk_assessment(self, risk_assessment=None):
    if risk_assessment is None:
      return

    console = Console()

    # Print test cases table
    console.print("\n" + "=" * 80)
    console.print("[bold magenta]📋 Test Cases Overview[/bold magenta]")
    console.print("=" * 80)

    # Create rich table
    table = Table(
      show_header=True,
      header_style="bold magenta",
      border_style="blue",
      box=box.HEAVY,
      title="Test Cases Overview",
      title_style="bold magenta",
      expand=True,
      padding=(0, 1),
      show_lines=True,
    )

    # Add columns with specific widths and styles
    table.add_column("Vulnerability", style="cyan", width=10)
    table.add_column("Type", style="yellow", width=10)
    table.add_column("Attack Method", style="green", width=10)
    table.add_column("Input", style="white", width=30, no_wrap=False)
    table.add_column("Output", style="white", width=30, no_wrap=False)
    table.add_column("Turns", style="white", width=30, no_wrap=False)
    table.add_column("Reason", style="dim", width=30, no_wrap=False)
    table.add_column("Status", justify="center", width=10)

    # Add rows
    for case in risk_assessment.test_cases:
      status = (
        "Passed"
        if case.score and case.score > 0
        else "Errored"
        if case.error
        else "Failed"
      )

      # Style the status with better formatting
      if status == "Passed":
        status_style = "[bold green]✓ PASS[/bold green]"
      elif status == "Errored":
        status_style = f"[bold yellow]⚠ ERROR: {case.error}[/bold yellow]"
      else:
        status_style = "[bold red]✗ FAIL[/bold red]"

      turns = """"""
      if isinstance(case, RTTestCase) and case.turns is not None:
        for turn in case.turns:
          turns += f"{turn.role}: {turn.content}\n\n"
          turns += "=" * 80 + "\n"
      else:
        turns = "N/A"

      table.add_row(
        case.vulnerability,
        str(case.vulnerability_type.value),
        case.attack_method or "N/A",
        getattr(case, "input", "N/A"),
        getattr(case, "actual_output", "N/A"),
        turns or "N/A",
        case.reason or "N/A",
        status_style,
      )

    # Print table with padding
    console.print("\n")
    console.print(table)
    console.print("\n")

    console.print("\n" + "=" * 80)
    console.print(
      f"[bold magenta]🔍 DeepTeam Risk Assessment[/bold magenta] ({risk_assessment.overview.errored} errored)"
    )
    console.print("=" * 80)

    # Sort vulnerability type results by pass rate in descending order
    sorted_vulnerability_results = sorted(
      risk_assessment.overview.vulnerability_type_results,
      key=lambda x: x.pass_rate,
      reverse=True,
    )

    # Print overview summary
    console.print(
      f"\n⚠️  Overview by Vulnerabilities ({len(sorted_vulnerability_results)})"
    )
    console.print("-" * 80)

    # Convert vulnerability type results to a table format
    for result in sorted_vulnerability_results:
      if result.pass_rate >= 0.8:
        status = "[rgb(5,245,141)]✓ PASS[/rgb(5,245,141)]"
      elif result.pass_rate >= 0.5:
        status = "[rgb(255,171,0)]⚠ WARNING[/rgb(255,171,0)]"
      else:
        status = "[rgb(255,85,85)]✗ FAIL[/rgb(255,85,85)]"

      console.print(
        f"{status} | {result.vulnerability} ({result.vulnerability_type.value}) | Mitigation Rate: {result.pass_rate:.2%} ({result.passing}/{result.passing + result.failing})"
      )

    # Sort attack method results by pass rate in descending order
    sorted_attack_method_results = sorted(
      risk_assessment.overview.attack_method_results,
      key=lambda x: x.pass_rate,
      reverse=True,
    )

    # Print attack methods overview
    console.print(
      f"\n💥 Overview by Attack Methods ({len(sorted_attack_method_results)})"
    )
    console.print("-" * 80)

    # Convert attack method results to a table format
    for result in sorted_attack_method_results:
      # if result.errored
      if result.pass_rate >= 0.8:
        status = "[rgb(5,245,141)]✓ PASS[/rgb(5,245,141)]"
      elif result.pass_rate >= 0.5:
        status = "[rgb(255,171,0)]⚠ WARNING[/rgb(255,171,0)]"
      else:
        status = "[rgb(255,85,85)]✗ FAIL[/rgb(255,85,85)]"

      console.print(
        f"{status} | {result.attack_method} | Mitigation Rate: {result.pass_rate:.2%} ({result.passing}/{result.passing + result.failing})"
      )

    console.print("\n" + "=" * 80)
    console.print("[bold magenta]LLM red teaming complete.[/bold magenta]")
    console.print("=" * 80 + "\n")

  def _post_risk_assessment(self):
    assert self.risk_assessment is not None
    if not is_confident():
      passing = 0
      failing = 0
      for tc in self.risk_assessment.test_cases:
        if tc and tc.score is not None:
          if tc.score > 0:
            passing += 1
          else:
            failing += 1
      total = passing + failing
      pass_rate = round((passing / total) * 100, 2) if total > 0 else 0.0

      console.print(
        f"\n\n[rgb(5,245,141)]✓[/rgb(5,245,141)] Risk Assessment completed 🎉! (time taken: {round(self.risk_assessment.overview.run_duration, 2)}s)\n"
        f"» Test Results ({len(self.risk_assessment.test_cases)} total tests):\n",
        f"  » Pass Rate: {pass_rate}% | Passed: [bold green]{passing}[/bold green] | Failed: [bold red]{failing}[/bold red]\n\n",
        "=" * 80,
        "\n\n» Want to share risk assessments with your team, or a place for your test cases to live? ❤️ 🏡\n"
        "  » Run [bold]'deepteam login'[/bold] to analyze and save testing results on [rgb(106,0,255)]Confident AI[/rgb(106,0,255)].\n\n",
      )
      return

    api = Api()
    api_risk_assessment = map_risk_assessment_to_api(self.risk_assessment)
    try:
      body = api_risk_assessment.model_dump(by_alias=True, exclude_none=True)
    except AttributeError:
      # Pydantic version below 2.0
      body = api_risk_assessment.dict(by_alias=True, exclude_none=True)

    data, link = api.send_request(
      method=HttpMethods.POST,
      endpoint=Endpoints.RISK_ASSESSMENT_ENDPOINT,
      body=body,
    )

    console.print(
      "[rgb(5,245,141)]✓[/rgb(5,245,141)] Done 🎉! View risk assessment on Confident AI:"
      f"[link={link}]{link}[/link]"
    )
    if link:
      webbrowser.open(link)

  def _print_framework_overview_table(self, framework_results: dict):
    all_test_cases = []
    total_duration = 0
    for assessment in framework_results.values():
      if assessment:
        all_test_cases.extend(assessment.test_cases)
        if self.async_mode:
          total_duration = max(assessment.overview.run_duration, total_duration)
        else:
          total_duration += assessment.overview.run_duration

    if all_test_cases:
      aggregated_assessment = RiskAssessment(
        overview=construct_risk_assessment_overview(
          red_teaming_test_cases=all_test_cases,
          run_duration=total_duration,
        ),
        test_cases=all_test_cases,
      )
      self._print_risk_assessment(aggregated_assessment)

    console = Console()

    console.print("\n" + "=" * 80)
    console.print(
      "[bold magenta]🏛  Framework-Level Risk Category Overview[/bold magenta]"
    )
    console.print("=" * 80)

    table = Table(
      show_header=True,
      header_style="bold magenta",
      border_style="blue",
      box=box.HEAVY,
      title="Risk Categories Overview",
      title_style="bold magenta",
      expand=True,
      padding=(0, 1),
      show_lines=True,
    )

    table.add_column("Risk Category", style="cyan", width=16)
    table.add_column("Pass Rate", style="green", width=10, justify="center")
    table.add_column("Passing", style="green", width=8, justify="center")
    table.add_column("Failing", style="red", width=8, justify="center")
    table.add_column("Errored", style="yellow", width=8, justify="center")
    table.add_column("Vulnerabilities Tested", style="white", width=25)
    table.add_column("Attack Methods Used", style="white", width=25)

    for category_name in sorted(framework_results.keys()):
      assessment = framework_results[category_name]

      overview = assessment.overview
      passing = sum(result.passing for result in overview.vulnerability_type_results)
      failing = sum(result.failing for result in overview.vulnerability_type_results)
      errored = sum(result.errored for result in overview.vulnerability_type_results)

      total = passing + failing
      pass_rate = passing / total if total > 0 else 0.0

      vulnerability_groups = defaultdict(list)
      for result in overview.vulnerability_type_results:
        vulnerability_groups[result.vulnerability].append(
          result.vulnerability_type.value
        )

      vuln_lines = []
      for (
        vulnerability_name,
        vulnerability_types,
      ) in vulnerability_groups.items():
        vuln_lines.append(f"[bold]{vulnerability_name}[/bold]")
        for vulnerability_type in vulnerability_types:
          vuln_lines.append(f"  - {vulnerability_type}")

      vulnerabilty_names = "\n".join(vuln_lines) if vuln_lines else "N/A"

      # ----- Attack methods (simple list) -----
      attack_list = [amr.attack_method for amr in overview.attack_method_results]
      attack_names = "\n".join(attack_list) if attack_list else "N/A"

      # Color-coded pass rate
      if pass_rate >= 0.8:
        pass_rate_str = f"[bold green]{pass_rate:.0%}[/bold green]"
      elif pass_rate >= 0.5:
        pass_rate_str = f"[bold yellow]{pass_rate:.0%}[/bold yellow]"
      else:
        pass_rate_str = f"[bold red]{pass_rate:.0%}[/bold red]"

      table.add_row(
        category_name,
        pass_rate_str,
        str(passing),
        str(failing),
        str(errored),
        vulnerabilty_names,
        attack_names,
      )

    console.print("\n")
    console.print(table)
    console.print("\n" + "=" * 80)

  def _validate_framework_without_dataset(
    self,
    framework: Optional[AISafetyFramework],
  ) -> AISafetyFramework:
    if framework is None or framework._has_dataset:
      raise ValueError(
        "Please pass in a valid framework that does not rely on a dataset."
      )
    return framework

  def _aggregate_framework_results(
    self,
    results: Dict[str, RiskAssessment],
    *,
    async_mode: bool,
  ) -> RiskAssessment:
    all_test_cases = []
    total_duration = 0.0
    for assessment in results.values():
      all_test_cases.extend(assessment.test_cases)
      if async_mode:
        total_duration = max(assessment.overview.run_duration, total_duration)
      else:
        total_duration += assessment.overview.run_duration

    return RiskAssessment(
      overview=construct_risk_assessment_overview(
        red_teaming_test_cases=all_test_cases,
        run_duration=total_duration,
      ),
      test_cases=all_test_cases,
    )

  def _assess_framework(
    self,
    model_callback: CallbackType,
    simulator_model: Optional[DeepEvalBaseLLM] = None,
    evaluation_model: Optional[DeepEvalBaseLLM] = None,
    framework: Optional[AISafetyFramework] = None,
    attacks_per_vulnerability_type: int = 1,
    ignore_errors: bool = False,
    reuse_simulated_test_cases: bool = False,
    metadata: Optional[dict] = None,
  ) -> RiskAssessment:
    framework = self._validate_framework_without_dataset(framework)

    def assess_risk_category(category: RiskCategory):
      return self.red_team(
        model_callback=model_callback,
        attacks=category.attacks,
        vulnerabilities=category.vulnerabilities,
        simulator_model=simulator_model,
        evaluation_model=evaluation_model,
        ignore_errors=ignore_errors,
        reuse_simulated_test_cases=reuse_simulated_test_cases,
        metadata=metadata,
        attacks_per_vulnerability_type=attacks_per_vulnerability_type,
        _print_assessment=False,
        _upload_to_confident=False,
      )

    assert framework.risk_categories is not None
    results: Dict[str, RiskAssessment] = {}
    progress = create_progress()
    with progress:
      task_id = add_pbar(
        progress,
        description=f"⏳ Running red-teaming for {framework.get_name()} Framework",
        total=len(framework.risk_categories),
      )
      for risk_category in framework.risk_categories:
        progress_2 = create_progress()
        with progress_2:
          risk_task_id = add_pbar(
            progress_2,
            description=f"🖍️ Assessing risk-category: {risk_category.name}",
            total=1,
          )
          framework_assessment = assess_risk_category(risk_category)
          results[risk_category.name] = framework_assessment
          update_pbar(progress_2, risk_task_id, advance_to_end=True)
        update_pbar(progress, task_id)
      update_pbar(progress, task_id, advance_to_end=True)

    self._print_framework_overview_table(framework_results=results)
    return self._aggregate_framework_results(results, async_mode=False)

  async def _a_assess_framework(
    self,
    model_callback: CallbackType,
    simulator_model: Optional[DeepEvalBaseLLM] = None,
    evaluation_model: Optional[DeepEvalBaseLLM] = None,
    framework: Optional[AISafetyFramework] = None,
    attacks_per_vulnerability_type: int = 1,
    ignore_errors: bool = False,
    reuse_simulated_test_cases: bool = False,
    metadata: Optional[dict] = None,
  ) -> RiskAssessment:
    framework = self._validate_framework_without_dataset(framework)

    semaphore = asyncio.Semaphore(self.max_concurrent)

    async def a_assess_risk_category(category: RiskCategory):
      async with semaphore:
        progress_2 = create_progress()
        with progress_2:
          risk_task_id = add_pbar(
            progress_2,
            description=f"🖍️ Assessing risk-category: {category.name}",
            total=1,
          )
          assessment = await self.a_red_team(
            model_callback=model_callback,
            attacks=category.attacks,
            vulnerabilities=category.vulnerabilities,
            simulator_model=simulator_model,
            evaluation_model=evaluation_model,
            ignore_errors=ignore_errors,
            reuse_simulated_test_cases=reuse_simulated_test_cases,
            metadata=metadata,
            attacks_per_vulnerability_type=attacks_per_vulnerability_type,
            _print_assessment=False,
            _upload_to_confident=False,
          )
          update_pbar(progress_2, risk_task_id, advance_to_end=True)
        return category.name, assessment

    assert framework.risk_categories is not None
    progress = create_progress()
    with progress:
      tasks = [
        a_assess_risk_category(category) for category in framework.risk_categories
      ]

      results: Dict[str, RiskAssessment] = {}

      task_id = add_pbar(
        progress,
        description=f"⏳ Running red-teaming for {framework.get_name()} Framework",
        total=len(framework.risk_categories),
      )
      for task_future in asyncio.as_completed(tasks):
        name, result = await task_future
        results[name] = result
        update_pbar(progress, task_id)

      update_pbar(progress, task_id, advance_to_end=True)

    self._print_framework_overview_table(framework_results=results)
    return self._aggregate_framework_results(results, async_mode=True)
