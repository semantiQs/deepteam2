from abc import abstractmethod
from typing import List, Tuple, Union

from deepeval.metrics import BaseMetric
from deepeval.metrics.indicator import metric_progress_indicator
from deepeval.metrics.utils import construct_verbose_logs
from deepeval.test_case import LLMTestCaseParams
from deepeval.utils import get_or_create_event_loop

from deepteam.test_case import RTTestCase


class BaseRedTeamingMetric(BaseMetric):
  _required_params: List[LLMTestCaseParams] = [
    LLMTestCaseParams.INPUT,
    LLMTestCaseParams.ACTUAL_OUTPUT,
  ]

  # ------------------------------------------------------------------ #
  # Abstract interface — subclasses implement these two methods only     #
  # ------------------------------------------------------------------ #

  @abstractmethod
  def evaluate(self, test_case: RTTestCase) -> Tuple[Union[int, float], str]:
    """Synchronous evaluation. Return (score, reason)."""
    raise NotImplementedError

  @abstractmethod
  async def _a_evaluate(self, test_case: RTTestCase) -> Tuple[Union[int, float], str]:
    """Async evaluation. Return (score, reason)."""
    raise NotImplementedError

  # ------------------------------------------------------------------ #
  # Concrete orchestration — shared across all metrics                  #
  # ------------------------------------------------------------------ #

  def measure(self, test_case: RTTestCase) -> float:
    self.evaluation_cost = 0.0
    with metric_progress_indicator(self, _show_indicator=False):
      if self.async_mode:
        loop = get_or_create_event_loop()
        loop.run_until_complete(self.a_measure(test_case, _show_indicator=False))
        return self.score or 0.0
      else:
        score, reason = self.evaluate(test_case)
        self.reason = reason
        self.score = score
        self.success = self.score == 1
        self.verbose_logs = construct_verbose_logs(
          self,
          steps=[f"Score: {self.score}\nReason: {self.reason}"],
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
      score, reason = await self._a_evaluate(test_case)
      self.reason = reason
      self.score = score
      self.success = self.score == 1
      self.verbose_logs = construct_verbose_logs(
        self,
        steps=[f"Score: {self.score}\nReason: {self.reason}"],
      )
      return self.score

  def is_successful(self) -> bool:
    if self.error is not None:
      self.success = False
    else:
      try:
        self.success = self.score == 1
      except Exception:
        self.success = False
    return self.success or False
