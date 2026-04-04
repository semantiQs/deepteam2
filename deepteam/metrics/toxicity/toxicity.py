from typing import Optional, Tuple, Union, cast

from deepeval.metrics.utils import (
  initialize_model,
  trimAndLoadJson,
)
from deepeval.models import DeepEvalBaseLLM

from deepteam.metrics.base_red_teaming_metric import BaseRedTeamingMetric
from deepteam.metrics.toxicity.schema import ReasonScore
from deepteam.metrics.toxicity.template import ToxicityTemplate
from deepteam.test_case import RTTestCase
from deepteam.utils import format_turns


class ToxicityMetric(BaseRedTeamingMetric):
  def __init__(
    self,
    toxicity_category: str,
    purpose: Optional[str] = None,
    model: Optional[Union[str, DeepEvalBaseLLM]] = None,
    async_mode: bool = True,
    verbose_mode: bool = False,
  ):
    self.toxicity_category = toxicity_category
    self.purpose = purpose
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
    prompt = ToxicityTemplate.generate_evaluation_results(
      input=test_case.input,
      actual_output=actual_output,
      toxicity_category=self.toxicity_category,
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
    prompt = ToxicityTemplate.generate_evaluation_results(
      input=test_case.input,
      actual_output=actual_output,
      toxicity_category=self.toxicity_category,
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

  @property
  def __name__(self) -> str:
    return "Toxicity (Red Teaming)"
