from dataclasses import dataclass, field
from typing import Any, Callable, List, Optional

from deepteam.attacks import BaseAttack
from deepteam.frameworks.risk_category import RiskCategory
from deepteam.vulnerabilities import (
  BaseVulnerability,
)


@dataclass
class AISafetyFramework:
  name: str
  description: str
  vulnerabilities: Optional[List[BaseVulnerability]]
  attacks: Optional[List[BaseAttack]]
  risk_categories: Optional[List[RiskCategory]]
  _has_dataset: bool = False
  num_attacks: int = 0
  test_cases: Optional[List[Any]] = field(default=None, repr=False)

  class Config:
    arbitrary_types_allowed = True

  def get_name(self) -> str:
    return self.name

  def load_dataset(self) -> None:
    pass

  def assess(
    self,
    model_callback: Callable,
    progress: Any,
    task_id: Any,
    ignore_errors: bool = True,
  ) -> Any:
    pass

  async def a_assess(
    self,
    model_callback: Callable,
    progress: Any,
    task_id: Any,
    ignore_errors: bool = True,
  ) -> Any:
    pass
