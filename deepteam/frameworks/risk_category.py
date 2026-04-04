from dataclasses import dataclass
from typing import List, Optional

from deepteam.attacks import BaseAttack
from deepteam.vulnerabilities import (
  BaseVulnerability,
)


@dataclass
class RiskCategory:
  name: str
  vulnerabilities: List[BaseVulnerability]
  attacks: List[BaseAttack]
  description: Optional[str] = None
  _display_name: Optional[str] = None
