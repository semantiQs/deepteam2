"""DeepTeam public package surface.

Prefer the top-level core API exported from this module for new integrations.
`red_team()` remains available as a legacy compatibility and convenience
entrypoint for frameworks, custom vulnerabilities, and unsupported
attack/capability combinations.
"""

import os
import re
import warnings

from deepteam._version import __version__
from deepteam.archetypes import (
  contextual_with_tools_and_retrieval_evaluation_builder,
  output_only_with_purpose_evaluation_builder,
)
from deepteam.compat import DeepEvalBackendAdapter
from deepteam.defaults import (
  create_builtin_registry,
  create_default_registry,
  get_default_registry,
)
from deepteam.factories import (
  attack_spec,
  capability_spec,
  capability_type,
  evaluation_spec,
  framework_spec,
  prompt_spec,
)
from deepteam.plan import RunConfig, RunPlan
from deepteam.registry import Registry, create_registry
from deepteam.results import RiskAssessmentResult, RunOverview, TestCaseResult
from deepteam.runner import Runner
from deepteam.specs import (
  AttackSpec,
  CapabilitySpec,
  CapabilityTypeSpec,
  EvaluationOutcome,
  EvaluationSpec,
  FrameworkSpec,
  PromptSpec,
)

# Import guardrails for production LLM safety
from deepteam.guardrails import (
  Guardrails,
)

# Legacy compatibility convenience entrypoint.
from deepteam.red_team import red_team

__all__ = [
  "red_team",
  "Guardrails",
  "Registry",
  "RunConfig",
  "RunPlan",
  "Runner",
  "RiskAssessmentResult",
  "RunOverview",
  "TestCaseResult",
  "CapabilitySpec",
  "CapabilityTypeSpec",
  "AttackSpec",
  "FrameworkSpec",
  "PromptSpec",
  "EvaluationSpec",
  "EvaluationOutcome",
  "DeepEvalBackendAdapter",
  "contextual_with_tools_and_retrieval_evaluation_builder",
  "output_only_with_purpose_evaluation_builder",
  "capability_type",
  "capability_spec",
  "attack_spec",
  "framework_spec",
  "prompt_spec",
  "evaluation_spec",
  "create_registry",
  "create_builtin_registry",
  "create_default_registry",
  "get_default_registry",
  "__version__",
]


def compare_versions(version1, version2):
  def normalize(v):
    return [int(x) for x in re.sub(r"(\.0+)*$", "", v).split(".")]

  return normalize(version1) > normalize(version2)


def check_for_update():
  return
  try:
    import requests

    try:
      response = requests.get("https://pypi.org/pypi/deepteam/json", timeout=5)
      latest_version = response.json()["info"]["version"]

      if compare_versions(latest_version, __version__):
        warnings.warn(
          f'You are using deepteam version {__version__}, however version {latest_version} is available. You should consider upgrading via the "pip install --upgrade deepteam" command.'
        )
    except (
      requests.exceptions.RequestException,
      requests.exceptions.ConnectionError,
      requests.exceptions.HTTPError,
      requests.exceptions.SSLError,
      requests.exceptions.Timeout,
    ):
      # when pypi servers go down
      pass
  except ModuleNotFoundError:
    # they're just getting the versione
    pass


def update_warning_opt_out():
  return os.getenv("DEEPEVAL_UPDATE_WARNING_OPT_OUT") == "YES"


if not update_warning_opt_out():
  check_for_update()
