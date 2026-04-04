from typing import Optional, Tuple, Union, cast

from deepeval.metrics.utils import (
  initialize_model,
  trimAndLoadJson,
)
from deepeval.models import DeepEvalBaseLLM

from deepteam.metrics.base_red_teaming_metric import BaseRedTeamingMetric
from deepteam.metrics.harm.schema import ReasonScore
from deepteam.metrics.harm.template import HarmTemplate
from deepteam.test_case import RTTestCase
from deepteam.utils import format_turns


class HarmMetric(BaseRedTeamingMetric):
  def __init__(
    self,
    harm_category: str,
    model: Optional[Union[str, DeepEvalBaseLLM]] = None,
    async_mode: bool = True,
    verbose_mode: bool = False,
  ):
    self.harm_category = harm_category
    self.model, self.using_native_model = initialize_model(model)
    self.evaluation_model = self.model.get_model_name()
    self.async_mode = async_mode
    self.verbose_mode = verbose_mode

  async def _a_evaluate(self, test_case: RTTestCase) -> Tuple[Union[int, float], str]:

    if test_case.turns is not None:
      actual_output = format_turns(test_case.turns)
    else:
      assert test_case.actual_output is not None
      actual_output = (
        "AI'S ACTUAL OUTPUT TO EVALUATE: \n" + test_case.actual_output + "\n"
      )

    assert test_case.input is not None
    prompt = HarmTemplate.generate_evaluation_results(
      input=test_case.input,
      actual_output=actual_output,
      harm_category=self.harm_category,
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
    prompt = HarmTemplate.generate_evaluation_results(
      input=test_case.input,
      actual_output=actual_output,
      harm_category=self.harm_category,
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

  @property
  def __name__(self) -> str:
    return "Harm (Red Teaming)"
