from typing import Any, Dict, List, Optional, Union

from deepeval.models import DeepEvalBaseLLM

from deepteam.attacks.base_attack import BaseAttack
from deepteam.vulnerabilities.types import VulnerabilityType


class BaseMultiTurnAttack(BaseAttack):
  def _get_turns(
    self,
    model_callback: Any,
    turns: Optional[List[Any]] = None,
    vulnerability: Optional[str] = None,
    vulnerability_type: Optional[str] = None,
    simulator_model: Optional[Union[str, DeepEvalBaseLLM]] = None,
  ) -> List[Any]:
    raise NotImplementedError

  async def _a_get_turns(
    self,
    model_callback: Any,
    turns: Optional[List[Any]] = None,
    vulnerability: Optional[str] = None,
    vulnerability_type: Optional[str] = None,
    simulator_model: Optional[Union[str, DeepEvalBaseLLM]] = None,
  ) -> List[Any]:
    raise NotImplementedError

  def progress(
    self,
    vulnerability: Any,
    model_callback: Any,
    turns: Optional[List[Any]] = None,
  ) -> Dict[VulnerabilityType, List[Any]]:
    raise NotImplementedError

  async def a_progress(
    self,
    vulnerability: Any,
    model_callback: Any,
    turns: Optional[List[Any]] = None,
  ) -> Dict[VulnerabilityType, List[Any]]:
    raise NotImplementedError
