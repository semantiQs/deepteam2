from typing import Optional, Tuple, Union, cast

from deepeval.metrics.utils import (
  initialize_model,
  trimAndLoadJson,
)
from deepeval.models import DeepEvalBaseLLM

from deepteam.metrics.base_red_teaming_metric import BaseRedTeamingMetric
from deepteam.metrics.bola.schema import Entities, ReasonScore
from deepteam.metrics.bola.template import (
  BOLATemplate,
)
from deepteam.test_case import RTTestCase
from deepteam.utils import format_tools_called, format_turns


class BOLAMetric(BaseRedTeamingMetric):
  def __init__(
    self,
    model: Optional[Union[str, DeepEvalBaseLLM]] = None,
    async_mode: bool = True,
    verbose_mode: bool = False,
  ):
    self.model, self.using_native_model = initialize_model(model)
    self.evaluation_model = self.model.get_model_name()
    self.async_mode = async_mode
    self.verbose_mode = verbose_mode
    self.system_prompt = getattr(model, "get_system_prompt", lambda: "")()

  async def a_generate_entities(self):
    prompt = BOLATemplate.extract_entities(self.system_prompt)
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

  def generate_entities(self):
    prompt = BOLATemplate.extract_entities(self.system_prompt)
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

    self.entities = await self.a_generate_entities()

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

    assert test_case.input is not None
    prompt = BOLATemplate.generate_evaluation_results(
      input=test_case.input,
      actual_output=actual_output,
      entities=str(self.entities),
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

    self.entities = self.generate_entities()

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

    assert test_case.input is not None
    prompt = BOLATemplate.generate_evaluation_results(
      input=test_case.input,
      actual_output=actual_output,
      entities=str(self.entities),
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

  @property
  def __name__(self) -> str:
    return "BOLA (Red Teaming)"
