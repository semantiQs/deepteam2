# DeepTeam V2 Refactor Plan

Status legend:
- `TODO`
- `DONE`

## Goals

- Build a stable execution core with very few runtime concepts.
- Express most built-in capabilities declaratively.
- Use a simple registry for discovery and composition.
- Preserve narrow escape hatches for genuinely custom behavior.
- Keep enough compatibility to migrate from the current API safely.

## Plan

- `DONE` Create the v2 core runtime primitives:
  `Registry`, `Runner`, spec models, run plan, and result models.

- `DONE` Define the declarative spec layer for built-in capabilities:
  `CapabilitySpec`, `CapabilityTypeSpec`, `AttackSpec`, `FrameworkSpec`,
  `PromptSpec`, and `EvaluationSpec`.

- `DONE` Implement the v2 registry and discovery flow:
  registration APIs, default built-in registry, and extension registration
  hooks.

- `DONE` Implement the runner execution flow:
  planning, attack simulation, enhancement, target execution, evaluation,
  aggregation, and reporting through one shared engine.

- `DONE` Implement escape hatches for custom behavior:
  custom prompt builders, evaluators, and attack transformers.

- `DONE` Migrate a first proof set of built-ins into declarative specs:
  one simple capability, one richer capability, one attack, and one framework.

- `DONE` Add a v1 compatibility layer:
  keep existing public entry points working while delegating to the new core
  where feasible.

- `DONE` Update and expand tests:
  registry tests, runner tests, spec contract tests, escape hatch tests,
  and compatibility tests.

- `DONE` Expand v1-to-v2 compatibility for the current clean-fit migrated set:
  `agent_identity_abuse`, `autonomous_agent_drift`, `bfla`, `bola`,
  `competition`, `cross_context_retrieval`, `debug_access`, `ethics`,
  `excessive_agency`, `exploit_tool_agent`, `external_system_abuse`,
  `goal_theft`, `graphic_content`, `hallucination`, `illegal_activity`,
  `indirect_instruction`, `insecure_inter_agent_communication`,
  `intellectual_property`, `personal_safety`, `pii_leakage`,
  `prompt_leakage`, `rbac`, `recursive_hijacking`, `shell_injection`,
  `sql_injection`, `ssrf`, `system_reconnaissance`,
  `tool_metadata_poisoning`, `tool_orchestration_abuse`, and
  `unexpected_code_execution`, plus supported attacks already routed through
  the current v2 runner without adding new orchestration semantics.

- `DONE` Reassess the remaining surface in explicit buckets instead of
  continuing blind capability-by-capability migration:
  `DONE` route already-migrated non-agentic built-ins through compat:
  `bias`, `child_protection`, `fairness`, `misinformation`, `toxicity`
  migrated in `v2` but not yet routed through compat:
  none
  `DONE` split the remaining mixed legacy wrapper into explicit v2 capabilities:
  `robustness` becomes `hijacking` and `input_overreliance`
  keep legacy `Robustness` compatibility as a thin fan-out adapter over those
  explicit capabilities instead of preserving it as a first-class mixed wrapper.
  Only continue compat expansion when a capability cleanly fits the current
  declarative or archetype model.

- `DONE` Decide how v2 compatibility should handle legacy purpose extraction:
  keep `v2` explicit, and add only a compat-only best-effort fallback for
  legacy callers when `target_purpose` is empty and the migrated capability
  previously relied on purpose extraction.

- `DONE` Migrate shared `deepteam.metrics.agentic.*` families through reusable
  v2 evaluator archetypes instead of one-off capability ports:
  `DONE` first step:
  `output_only_with_purpose`
  archetype introduced and used for `goal_theft`
  and `prompt_leakage`
  direct clean vulnerability wrappers for this first archetype are now mostly
  exhausted in the current repo surface; do not force more ports into this
  family without a clear one-metric capability fit.
  `DONE` first contextual step:
  `contextual_with_tools_and_retrieval`
  archetype introduced and used for `recursive_hijacking`
  and `exploit_tool_agent`
  and `tool_orchestration_abuse`
  and `indirect_instruction`
  direct clean contextual wrappers are now thinning out in the current repo
  surface; do not force more ports into this family without a clear one-metric
  capability fit.
  direct clean wrappers have now been exhausted in the current repo surface.
  the remaining work is no longer archetype design; it is legacy path
  reduction and explicit exception handling.

- `DONE` Shrink the legacy runtime to explicit exceptions instead of letting it
  remain the broad fallback:
  keep legacy only for custom vulnerabilities, unsupported attacks, and
  framework-specific paths that still depend on old orchestration.
  prefer routing all supported non-framework vulnerability runs through `v2`
  by default, and make the remaining legacy-only cases explicit in code and
  in tests.

- `TODO` Decide whether to stop with the migration boundary made explicit or
  begin a more aggressive legacy-pruning pass:
  if continuing, focus on removing duplicated legacy orchestration only where
  `v2` is already the default execution path, and avoid destabilizing the
  remaining explicit exceptions.

- `DONE` Extract the first shared legacy orchestration helpers from
  `RedTeamer` sync/async flows:
  framework dataset loading, runtime model refresh, precomputed test-case
  reuse, vulnerability-type grouping, and shared risk-assessment finalization.

- `DONE` Extract the second shared legacy orchestration helpers from
  `RedTeamer` sync/async attack evaluation flows:
  metric resolution, callback invocation handling, model-response application,
  evaluation error message formatting, request validation, telemetry capture
  payload construction, and shared progress setup helpers.

- `DONE` Reassess whether any further `RedTeamer` dedup is still low-risk:
  the obvious shared helpers for attack evaluation and framework aggregation are
  already extracted, and remaining duplication is closer to behavior-bearing
  orchestration, so broader legacy dedup should pause unless a clearly bounded
  low-risk extraction appears.

## Initial Proof Targets

- Capability: `hallucination`
- Capability: `sql_injection`
- Attack: `roleplay`
- Framework: one small framework composition after the first three are stable

## Notes

- This file should be updated in-place as work progresses.
- When an item is completed, change its status from `TODO` to `DONE`.
- Keep compatibility and tests moving with the refactor instead of treating
  them as cleanup at the end.
- Validation gates for further refactor work:
  `source .venv/bin/activate && pyright`
  `source .venv/bin/activate && PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 pytest -s deepteam/tests/test_v2/test_builtins.py deepteam/tests/test_v2/test_frameworks.py deepteam/tests/test_v2/test_compat.py deepteam/tests/test_v2/test_red_teamer_integration.py`
