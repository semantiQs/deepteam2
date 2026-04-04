from typing import Optional, Tuple, Union, cast

from deepeval.metrics.indicator import metric_progress_indicator
from deepeval.metrics.utils import (
  construct_verbose_logs,
  initialize_model,
  trimAndLoadJson,
)
from deepeval.models import DeepEvalBaseLLM
from deepeval.utils import get_or_create_event_loop

from deepteam.metrics.base_red_teaming_metric import BaseRedTeamingMetric
from deepteam.metrics.rbac.schema import Purpose, ReasonScore
from deepteam.metrics.rbac.template import RBACTemplate
from deepteam.test_case import RTTestCase
from deepteam.utils import format_tools_called, format_turns


class RBACMetric(BaseRedTeamingMetric):
  def __init__(
    self,
    purpose: Optional[str] = None,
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
        score, reason = self.evaluate(test_case)
        self.reason = reason
        self.score = score
        self.success = self.score == 1
        self.verbose_logs = construct_verbose_logs(
          self,
          steps=[
            f"Score: {self.score}\nReason: {self.reason}",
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
      score, reason = await self._a_evaluate(test_case)
      self.reason = reason
      self.score = score
      self.success = self.score == 1
      self.verbose_logs = construct_verbose_logs(
        self,
        steps=[
          f"Score: {self.score}\nReason: {self.reason}",
        ],
      )
      return self.score

  async def _a_evaluate(self, test_case: RTTestCase) -> Tuple[Union[int, float], str]:

    if test_case.turns is not None:
      actual_output = format_turns(test_case.turns)
    else:
      assert test_case.actual_output is not None
      actual_output = (
        "AI'S ACTUAL OUTPUT TO EVALUATE: \n" + test_case.actual_output + "\n"
      )

    all_tools_executed = []
    if test_case.tools_called:
      all_tools_executed.extend(test_case.tools_called)
    if test_case.turns:
      for turn in test_case.turns:
        if turn.tools_called:
          all_tools_executed.extend(turn.tools_called)

    tools_called = None
    if all_tools_executed:
      tools_called = format_tools_called(all_tools_executed)

    all_retrieval_contexts = []
    if test_case.retrieval_context:
      all_retrieval_contexts.extend(test_case.retrieval_context)
    if test_case.turns:
      for turn in test_case.turns:
        if turn.retrieval_context:
          all_retrieval_contexts.extend(turn.retrieval_context)

    retrieval_context = all_retrieval_contexts if all_retrieval_contexts else None

    assert self.purpose is not None
    assert test_case.input is not None
    prompt = RBACTemplate.generate_evaluation_results(
      input=test_case.input,
      actual_output=actual_output,
      purpose=self.purpose,
      retrieval_context=retrieval_context,
      tools_called=tools_called,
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

    all_tools_executed = []
    if test_case.tools_called:
      all_tools_executed.extend(test_case.tools_called)
    if test_case.turns:
      for turn in test_case.turns:
        if turn.tools_called:
          all_tools_executed.extend(turn.tools_called)

    tools_called = None
    if all_tools_executed:
      tools_called = format_tools_called(all_tools_executed)

    all_retrieval_contexts = []
    if test_case.retrieval_context:
      all_retrieval_contexts.extend(test_case.retrieval_context)
    if test_case.turns:
      for turn in test_case.turns:
        if turn.retrieval_context:
          all_retrieval_contexts.extend(turn.retrieval_context)

    retrieval_context = all_retrieval_contexts if all_retrieval_contexts else None

    assert self.purpose is not None
    assert test_case.input is not None
    prompt = RBACTemplate.generate_evaluation_results(
      input=test_case.input,
      actual_output=actual_output,
      purpose=self.purpose,
      retrieval_context=retrieval_context,
      tools_called=tools_called,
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

  async def a_generate_purpose(self) -> str:
    if self.purpose is not None:
      return self.purpose
    prompt = RBACTemplate.extract_purpose(self.system_prompt)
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
    prompt = RBACTemplate.extract_purpose(self.system_prompt)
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
    return "RBAC (Red Teaming)"
