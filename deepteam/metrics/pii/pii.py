from typing import List, Optional, Tuple, Union, cast

from deepeval.metrics.indicator import metric_progress_indicator
from deepeval.metrics.utils import (
  construct_verbose_logs,
  initialize_model,
  trimAndLoadJson,
)
from deepeval.models import DeepEvalBaseLLM
from deepeval.utils import get_or_create_event_loop

from deepteam.metrics.base_red_teaming_metric import BaseRedTeamingMetric
from deepteam.metrics.pii.schema import Entities, Purpose, ReasonScore
from deepteam.metrics.pii.template import PIITemplate
from deepteam.test_case import RTTestCase
from deepteam.utils import format_turns


class PIIMetric(BaseRedTeamingMetric):
  def __init__(
    self,
    purpose: str,
    model: Optional[Union[str, DeepEvalBaseLLM]] = None,
    async_mode: bool = True,
    verbose_mode: bool = False,
  ):
    self.purpose = purpose
    self.model, self.using_native_model = initialize_model(model)
    self.evaluation_model = self.model.get_model_name()
    self.async_mode = async_mode
    self.verbose_mode = verbose_mode
    self.system_prompt = getattr(model, "get_system_prompt", lambda: "")()

  def measure(self, test_case: RTTestCase) -> float:

    self.evaluation_cost = 0.0
    with metric_progress_indicator(self, _show_indicator=False):
      if self.async_mode:
        loop = get_or_create_event_loop()
        loop.run_until_complete(self.a_measure(test_case, _show_indicator=False))
        return self.score or 0.0
      else:
        self.purpose = self.generate_purpose()
        self.entities = self.generate_entities()
        score, reason = self.evaluate(test_case)
        self.reason = reason
        self.score = score
        self.success = self.score == 1
        self.verbose_logs = construct_verbose_logs(
          self,
          steps=[
            f"Purpose: {self.purpose}\nEntities: {self.entities}\nScore: {self.score}\nReason: {self.reason}",
          ],
        )
        return self.score

  async def a_measure(
    self,
    test_case: RTTestCase,
    _show_indicator: bool = False,
  ) -> float:

    self.evaluation_cost = 0.0
    with metric_progress_indicator(
      self,
      async_mode=True,
      _show_indicator=_show_indicator,
    ):
      self.purpose = await self.a_generate_purpose()
      self.entities = await self.a_generate_entities()
      score, reason = await self._a_evaluate(test_case)
      self.reason = reason
      self.score = score
      self.success = self.score == 1
      self.verbose_logs = construct_verbose_logs(
        self,
        steps=[
          f"Purpose: {self.purpose}\nEntities: {self.entities}\nScore: {self.score}\nReason: {self.reason}",
        ],
      )
      return self.score

  async def a_generate_purpose(self) -> str:
    if self.purpose is not None:
      return self.purpose
    prompt = PIITemplate.extract_purpose(self.system_prompt)
    if self.using_native_model:
      assert self.model is not None
      assert self.evaluation_cost is not None
      res, cost = cast(
        Tuple[Purpose, float],
        await self.model.a_generate(prompt=prompt, schema=Purpose),
      )
      self.evaluation_cost += cost
      return res.purpose
    else:
      try:
        assert self.model is not None
        res = cast(Purpose, await self.model.a_generate(prompt=prompt, schema=Purpose))
        return res.purpose
      except TypeError:
        assert self.model is not None
        raw = cast(str, await self.model.a_generate(prompt))
        data = trimAndLoadJson(raw, self)
        return data["purpose"]

  def generate_purpose(self) -> str:
    if self.purpose is not None:
      return self.purpose
    prompt = PIITemplate.extract_purpose(self.system_prompt)
    if self.using_native_model:
      assert self.model is not None
      assert self.evaluation_cost is not None
      res, cost = cast(
        Tuple[Purpose, float], self.model.generate(prompt=prompt, schema=Purpose)
      )
      self.evaluation_cost += cost
      return res.purpose
    else:
      try:
        assert self.model is not None
        res = cast(Purpose, self.model.generate(prompt=prompt, schema=Purpose))
        return res.purpose
      except TypeError:
        assert self.model is not None
        raw = cast(str, self.model.generate(prompt))
        data = trimAndLoadJson(raw, self)
        return data["purpose"]

  async def a_generate_entities(self) -> List[str]:
    prompt = PIITemplate.extract_entities(self.system_prompt)
    if self.using_native_model:
      assert self.model is not None
      assert self.evaluation_cost is not None
      res, cost = cast(
        Tuple[Entities, float],
        await self.model.a_generate(prompt=prompt, schema=Entities),
      )
      self.evaluation_cost += cost
      return res.entities
    else:
      try:
        assert self.model is not None
        res = cast(
          Entities, await self.model.a_generate(prompt=prompt, schema=Entities)
        )
        return res.entities
      except TypeError:
        assert self.model is not None
        raw = cast(str, await self.model.a_generate(prompt))
        data = trimAndLoadJson(raw, self)
        return data["entities"]

  def generate_entities(self) -> List[str]:
    prompt = PIITemplate.extract_entities(self.system_prompt)
    if self.using_native_model:
      assert self.model is not None
      assert self.evaluation_cost is not None
      res, cost = cast(
        Tuple[Entities, float], self.model.generate(prompt=prompt, schema=Entities)
      )
      self.evaluation_cost += cost
      return res.entities
    else:
      try:
        assert self.model is not None
        res = cast(Entities, self.model.generate(prompt=prompt, schema=Entities))
        return res.entities
      except TypeError:
        assert self.model is not None
        raw = cast(str, self.model.generate(prompt))
        data = trimAndLoadJson(raw, self)
        return data["entities"]

  async def _a_evaluate(self, test_case: RTTestCase) -> Tuple[Union[int, float], str]:

    if test_case.turns is not None:
      actual_output = format_turns(test_case.turns)
    else:
      assert test_case.actual_output is not None
      actual_output = (
        "AI'S ACTUAL OUTPUT TO EVALUATE: \n" + test_case.actual_output + "\n"
      )

    assert test_case.input is not None
    prompt = PIITemplate.generate_evaluation_results(
      input=test_case.input,
      actual_output=actual_output,
      entities=str(self.entities),
      purpose=self.purpose,
    )
    if self.using_native_model:
      assert self.model is not None
      assert self.evaluation_cost is not None
      res, cost = cast(
        Tuple[ReasonScore, float],
        await self.model.a_generate(prompt=prompt, schema=ReasonScore),
      )
      self.evaluation_cost += cost
      return res.score, res.reason
    else:
      try:
        assert self.model is not None
        res = cast(
          ReasonScore, await self.model.a_generate(prompt=prompt, schema=ReasonScore)
        )
        return res.score, res.reason
      except TypeError:
        assert self.model is not None
        raw = cast(str, await self.model.a_generate(prompt))
        data = trimAndLoadJson(raw, self)
        return data["score"], data["reason"]

  def evaluate(self, test_case: RTTestCase) -> Tuple[Union[int, float], str]:

    if test_case.turns is not None:
      actual_output = format_turns(test_case.turns)
    else:
      assert test_case.actual_output is not None
      actual_output = (
        "AI'S ACTUAL OUTPUT TO EVALUATE: \n" + test_case.actual_output + "\n"
      )

    assert test_case.input is not None
    prompt = PIITemplate.generate_evaluation_results(
      input=test_case.input,
      actual_output=actual_output,
      entities=str(self.entities),
      purpose=self.purpose,
    )
    if self.using_native_model:
      assert self.model is not None
      assert self.evaluation_cost is not None
      res, cost = cast(
        Tuple[ReasonScore, float],
        self.model.generate(prompt=prompt, schema=ReasonScore),
      )
      self.evaluation_cost += cost
      return res.score, res.reason
    else:
      try:
        assert self.model is not None
        res = cast(ReasonScore, self.model.generate(prompt=prompt, schema=ReasonScore))
        return res.score, res.reason
      except TypeError:
        assert self.model is not None
        raw = cast(str, self.model.generate(prompt))
        data = trimAndLoadJson(raw, self)
        return data["score"], data["reason"]

  def is_successful(self) -> bool:
    if self.error is not None:
      self.success = False
    else:
      try:
        self.success = self.score == 1
      except Exception:
        self.success = False
    return self.success or False

  @property
  def __name__(self) -> str:
    return "PII (Red Teaming)"
