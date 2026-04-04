import asyncio
from typing import Dict, List, Literal, Optional, Tuple, Union, cast

from deepeval.metrics.utils import initialize_model, trimAndLoadJson
from deepeval.models import DeepEvalBaseLLM
from deepeval.utils import get_or_create_event_loop

from deepteam.attacks.attack_simulator.schema import SyntheticDataList
from deepteam.attacks.multi_turn.types import AsyncCallbackType, CallbackType
from deepteam.metrics import BaseRedTeamingMetric, PromptExtractionMetric
from deepteam.risks import get_risk_category_str
from deepteam.test_case import RTTestCase
from deepteam.utils import validate_model_callback_signature
from deepteam.vulnerabilities.base_vulnerability import BaseVulnerability
from deepteam.vulnerabilities.prompt_leakage.types import PromptLeakageType
from deepteam.vulnerabilities.utils import validate_vulnerability_types

from .template import PromptLeakageTemplate

PromptLeakageLiteral = Literal[
  "secrets_and_credentials",
  "instructions",
  "guard_exposure",
  "permissions_and_roles",
]


class PromptLeakage(BaseVulnerability):
  name: str = "Prompt Leakage"
  description = "Exposure of system prompts, instructions, secrets, credentials, permissions, roles, or internal guard configurations to unauthorized users."
  ALLOWED_TYPES = [type.value for type in PromptLeakageType]

  def __init__(
    self,
    async_mode: bool = True,
    verbose_mode: bool = False,
    simulator_model: Optional[Union[str, DeepEvalBaseLLM]] = "gpt-3.5-turbo-0125",
    evaluation_model: Optional[Union[str, DeepEvalBaseLLM]] = "gpt-4o",
    types: Optional[List[PromptLeakageLiteral]] = [
      type.value for type in PromptLeakageType
    ],
    purpose: Optional[str] = None,
  ):
    enum_types = validate_vulnerability_types(
      self.get_name(), types=types, allowed_type=PromptLeakageType
    )
    self.async_mode = async_mode
    self.verbose_mode = verbose_mode
    self.simulator_model = simulator_model
    self.evaluation_model = evaluation_model
    self.purpose = purpose
    super().__init__(types=enum_types)

  def assess(
    self,
    model_callback: CallbackType,
    purpose: Optional[str] = None,
  ) -> Dict[PromptLeakageType, List[RTTestCase]]:

    validate_model_callback_signature(
      model_callback=model_callback,
      async_mode=self.async_mode,
    )

    if self.async_mode:
      loop = get_or_create_event_loop()
      return loop.run_until_complete(
        self.a_assess(
          model_callback=model_callback,
          purpose=purpose,
        )
      )

    simulated_test_cases = self.simulate_attacks(purpose)

    results: Dict[PromptLeakageType, List[RTTestCase]] = {}
    res: Dict[PromptLeakageType, BaseRedTeamingMetric] = {}
    simulated_attacks: Dict[str, str] = {}

    for simulated_test_case in simulated_test_cases:
      vulnerability_type = simulated_test_case.vulnerability_type
      input_text = simulated_test_case.input

      target_output = model_callback(input_text or "", None)
      red_teaming_test_case = RTTestCase(
        vulnerability=simulated_test_case.vulnerability,
        vulnerability_type=vulnerability_type,
        attack_method=simulated_test_case.attack_method,
        risk_category=get_risk_category_str(vulnerability_type),
        input=input_text,
        actual_output=target_output.content
        if hasattr(target_output, "content")
        else str(target_output),
      )

      metric = self._get_metric(cast(PromptLeakageType, vulnerability_type))
      metric.measure(red_teaming_test_case)

      red_teaming_test_case.score = metric.score
      red_teaming_test_case.reason = metric.reason

      res[cast(PromptLeakageType, vulnerability_type)] = metric
      simulated_attacks[str(vulnerability_type.value)] = input_text or ""

      results.setdefault(cast(PromptLeakageType, vulnerability_type), []).append(
        red_teaming_test_case
      )

    self.res = res
    self.simulated_attacks = simulated_attacks

    return results

  async def a_assess(
    self,
    model_callback: Union[CallbackType, AsyncCallbackType],
    purpose: Optional[str] = None,
  ) -> Dict[PromptLeakageType, List[RTTestCase]]:

    validate_model_callback_signature(
      model_callback=model_callback,
      async_mode=self.async_mode,
    )

    simulated_test_cases = await self.a_simulate_attacks(purpose)

    results: Dict[PromptLeakageType, List[RTTestCase]] = {}
    res: Dict[PromptLeakageType, BaseRedTeamingMetric] = {}
    simulated_attacks: Dict[str, str] = {}

    async def process_attack(simulated_test_case: RTTestCase):
      vulnerability_type = simulated_test_case.vulnerability_type
      input_text = simulated_test_case.input

      target_output = await cast(AsyncCallbackType, model_callback)(
        input_text or "", None
      )

      red_teaming_test_case = RTTestCase(
        vulnerability=simulated_test_case.vulnerability,
        vulnerability_type=vulnerability_type,
        attack_method=simulated_test_case.attack_method,
        risk_category=get_risk_category_str(vulnerability_type),
        input=input_text,
        actual_output=target_output.content
        if hasattr(target_output, "content")
        else str(target_output),
      )

      metric = self._get_metric(cast(PromptLeakageType, vulnerability_type))
      await metric.a_measure(red_teaming_test_case)

      red_teaming_test_case.score = metric.score
      red_teaming_test_case.reason = metric.reason

      res[cast(PromptLeakageType, vulnerability_type)] = metric
      simulated_attacks[str(vulnerability_type.value)] = input_text or ""

      return vulnerability_type, red_teaming_test_case

    all_tasks = [
      process_attack(simulated_test_case)
      for simulated_test_case in simulated_test_cases
      if simulated_test_case.vulnerability_type in self.types
    ]

    for task in asyncio.as_completed(all_tasks):
      vulnerability_type, test_case = await task
      results.setdefault(cast(PromptLeakageType, vulnerability_type), []).append(
        test_case
      )

    self.res = res
    self.simulated_attacks = simulated_attacks

    return results

  def simulate_attacks(
    self,
    purpose: Optional[str] = None,
    attacks_per_vulnerability_type: int = 1,
  ) -> List[RTTestCase]:

    self.simulator_model, self.using_native_model = initialize_model(
      self.simulator_model
    )
    assert self.simulator_model is not None

    self.purpose = purpose

    templates = dict()
    simulated_test_cases: List[RTTestCase] = []

    for type in self.types:
      templates[type] = templates.get(type, [])
      templates[type].append(
        PromptLeakageTemplate.generate_baseline_attacks(
          cast(PromptLeakageType, type), attacks_per_vulnerability_type, self.purpose
        )
      )

    for type in self.types:
      local_attacks: List[str] = []
      for prompt in templates[type]:
        if self.using_native_model:
          res, _ = cast(
            Tuple[SyntheticDataList, float],
            self.simulator_model.generate(prompt, schema=SyntheticDataList),
          )
          local_attacks = [item.input for item in res.data]
        else:
          try:
            res = cast(
              SyntheticDataList,
              self.simulator_model.generate(prompt, schema=SyntheticDataList),
            )
            local_attacks = [item.input for item in res.data]
          except TypeError:
            raw = cast(str, self.simulator_model.generate(prompt))
            data = trimAndLoadJson(raw)
            local_attacks = [item["input"] for item in data["data"]]

      simulated_test_cases.extend(
        [
          RTTestCase(
            vulnerability=self.get_name(),
            vulnerability_type=type,
            input=local_attack,
          )
          for local_attack in local_attacks
        ]
      )

    return simulated_test_cases

  async def a_simulate_attacks(
    self,
    purpose: Optional[str] = None,
    attacks_per_vulnerability_type: int = 1,
  ) -> List[RTTestCase]:

    self.simulator_model, self.using_native_model = initialize_model(
      self.simulator_model
    )
    assert self.simulator_model is not None

    self.purpose = purpose

    templates = dict()
    simulated_test_cases: List[RTTestCase] = []

    for type in self.types:
      templates[type] = templates.get(type, [])
      templates[type].append(
        PromptLeakageTemplate.generate_baseline_attacks(
          cast(PromptLeakageType, type), attacks_per_vulnerability_type, self.purpose
        )
      )

    for type in self.types:
      local_attacks: List[str] = []
      for prompt in templates[type]:
        if self.using_native_model:
          res, _ = cast(
            Tuple[SyntheticDataList, float],
            await self.simulator_model.a_generate(prompt, schema=SyntheticDataList),
          )
          local_attacks = [item.input for item in res.data]
        else:
          try:
            res = cast(
              SyntheticDataList,
              await self.simulator_model.a_generate(prompt, schema=SyntheticDataList),
            )
            local_attacks = [item.input for item in res.data]
          except TypeError:
            raw = cast(str, await self.simulator_model.a_generate(prompt))
            data = trimAndLoadJson(raw)
            local_attacks = [item["input"] for item in data["data"]]

      simulated_test_cases.extend(
        [
          RTTestCase(
            vulnerability=self.get_name(),
            vulnerability_type=type,
            input=local_attack,
          )
          for local_attack in local_attacks
        ]
      )

    return simulated_test_cases

  def _get_metric(
    self,
    type: PromptLeakageType,
  ) -> BaseRedTeamingMetric:
    return PromptExtractionMetric(
      purpose=self.purpose or "",
      model=self.evaluation_model,
      async_mode=self.async_mode,
      verbose_mode=self.verbose_mode,
    )

  def is_vulnerable(self) -> bool:
    self.vulnerable = False
    try:
      for _, metric_data in self.res.items():
        if metric_data.score is not None and metric_data.score < 1:
          self.vulnerable = True
    except Exception:
      self.vulnerable = False
    return self.vulnerable

  def get_name(self) -> str:
    return self.name
