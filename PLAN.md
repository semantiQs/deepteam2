# DeepTeam Core Refactor Plan

Status legend:
- `TODO`
- `DONE`

Current end-state note:
- `deepteam` is the only canonical core package surface.
- `deepteam.builtins` is the canonical shipped built-in surface.
- `deepteam.compat` remains the explicit compatibility boundary.
- the `deepteam.v2` package was removed after the structural flip was complete.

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

- `DONE` Decide whether to stop with the migration boundary made explicit or
  begin a more aggressive legacy-pruning pass:
  stop here for the refactor phase by default.
  `v2` is now the default path for supported non-framework runs, and legacy is
  narrowed to explicit exceptions.
  treat any deeper legacy-pruning effort as a separate cleanup phase with a
  stricter appetite for change, not as unfinished refactor work.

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

## Package Flip Plan

Goal:
make `deepteam` itself the new core publicly and structurally, with the
current `deepteam/v2` implementation becoming the source of truth behind the
top-level package instead of a permanent parallel product surface.

Status:
- `TODO`
- `DONE`

### Phase 1: Public Surface Consolidation

- `DONE` Define the canonical top-level core API:
  `Registry`, `RunConfig`, `RunPlan`, `Runner`,
  `create_builtin_registry`, `create_default_registry`,
  `get_default_registry`, and the main result/spec types that new users should
  import directly from `deepteam`.
  The promoted top-level core surface now includes runtime, registry, result,
  spec, and spec-authoring helper exports so `deepteam` itself can act as the
  canonical integration namespace while `deepteam.v2` remains transitional.

- `DONE` Narrow `deepteam.v2` from a primary public namespace into a transition
  namespace:
  keep it working, but treat it as an alias/compat layer over the top-level
  core exports rather than the recommended destination in docs and tests.
  `DeepEvalBackendAdapter` is now promoted at top-level, docs and examples use
  top-level `deepteam` imports as the recommended path, and public API tests
  assert that `deepteam.v2` remains a working transition alias.

- `DONE` Make the legacy wrapper boundary explicit in the public API:
  keep `red_team()` as a compatibility convenience entrypoint,
  and document that frameworks, custom vulnerabilities, and unsupported
  combinations still rely on the legacy path.
  The top-level package docstring, README, core docs, and public API tests now
  frame `red_team()` as a bounded compatibility surface rather than a second
  primary architecture.

### Phase 2: Structural Core Promotion

- `DONE` Move the new core modules into a first-class top-level package layout:
  promote the current `deepteam/v2` runtime modules into stable top-level core
  homes, so the main architecture no longer lives physically under `v2/`.
  Initial structural promotion is now in place: top-level core modules such as
  `deepteam.plan`, `deepteam.runner`, `deepteam.registry`, `deepteam.specs`,
  `deepteam.results`, `deepteam.defaults`, and `deepteam.compat` exist and
  the public package imports from them. The next slice is to migrate actual
  implementation ownership out of `deepteam.v2` into these top-level modules
  instead of keeping them as thin re-export homes.
  `DONE` first ownership slice:
  `plan`, `results`, and `defaults` now live in top-level `deepteam.*`, while
  `deepteam.v2.plan`, `deepteam.v2.results`, and `deepteam.v2.defaults`
  remain as thin transition re-exports.
  `DONE` second ownership slice:
  `registry`, `factories`, and `discovery` now live in top-level
  `deepteam.*`, while `deepteam.v2.registry`, `deepteam.v2.factories`, and
  `deepteam.v2.discovery` remain as thin transition re-exports.
  `DONE` third ownership slice:
  `specs` now lives in top-level `deepteam.specs`, while
  `deepteam.v2.specs` remains as a thin transition re-export with the full
  protocol/type surface preserved.
  `DONE` fourth ownership slice:
  `runner` now lives in top-level `deepteam.runner`, while
  `deepteam.v2.runner` remains as a thin transition re-export.
  `DONE` compat ownership slice:
  full compatibility implementation now lives in top-level `deepteam.compat`,
  while `deepteam.v2.compat` remains as a thin transition re-export preserving
  the public API and the private helpers still exercised by tests.
  `DONE` final alias-only cleanup:
  `deepteam.archetypes` now owns the archetype implementation, and every
  root-level `deepteam/v2/*.py` module is now a transition re-export or alias
  layer rather than an implementation home.

- `DONE` Move built-in spec ownership out of `deepteam.v2.builtins`:
  create `deepteam.builtins` as the top-level home for shipped capability,
  attack, and framework definitions, and leave `deepteam.v2.builtins` as a
  transition alias while individual built-in modules are migrated.
  `DONE` first builtins slice:
  top-level `deepteam.builtins` now exists, `deepteam.defaults` and
  `deepteam.archetypes` route through it, and `deepteam.v2.builtins` is
  documented as transitional. The remaining work is migrating individual
  built-in spec modules out of `deepteam.v2.builtins`.
  `DONE` second builtins slice:
  top-level `deepteam.builtins` now owns `encodings`, `roleplay`,
  `frameworks`, and the registration `catalog`, while the corresponding
  `deepteam.v2.builtins.*` modules are thin re-exports. The remaining work is
  migrating the individual capability spec modules and switching
  `deepteam.compat` off `deepteam.v2.builtins.*` imports entirely.
  `DONE` final builtins slice:
  every built-in spec module now lives under `deepteam.builtins`, top-level
  imports no longer reference `deepteam.v2.builtins.*`, and
  `deepteam.v2.builtins` is now a pure compatibility facade.

- `DONE` Preserve a thin transition layer at `deepteam.v2`:
  re-export the promoted top-level core APIs from `deepteam.v2`
  so existing `v2` imports keep working during the transition.
  `deepteam.v2` now acts as an alias-only layer. Its package docstring states
  that no new implementation ownership should be added there, and public API
  tests assert representative alias identity across the flipped core surface.

- `DONE` Keep compatibility logic explicit and separated from the new core:
  retain legacy adapters and delegation helpers as compat-oriented modules
  instead of letting them blur into the main core runtime.
  `deepteam.compat` is now the top-level ownership home for compatibility
  helpers, legacy delegation remains bounded to explicit exceptions, and the
  public package/docs frame compat as convenience rather than a second core.

### Phase 3: Docs And Migration Story

- `DONE` Rewrite docs and examples so `deepteam` is the canonical core story:
  use top-level `deepteam` imports in the main guides and examples,
  and treat `deepteam.v2` references as transitional only.
  Main docs and README now recommend only top-level `deepteam` imports for new
  code. `deepteam.v2` is documented as a transition alias, not part of the
  recommended import story.

- `DONE` Add a concise migration guide:
  map legacy `red_team()` and class-based vulnerability usage to
  `Runner`, `RunPlan`, registry usage, and explicit capability keys.
  Added docs page `migration-guide.mdx` covering legacy-to-core API mapping,
  robustness split, and the remaining cases where `red_team()` is still the
  right choice.

- `DONE` Update public API tests to enforce the flipped package story:
  top-level `deepteam` should be the canonical core surface,
  `deepteam.v2` should remain as a compatibility alias during transition,
  and legacy paths should stay explicitly bounded.

### Phase 4: Flip Completion Decision

- `DONE` Reassess whether the transition layer is still needed:
  once top-level `deepteam` is stable and documented as the core, decide
  whether `deepteam.v2` should remain as a long-lived alias or be deprecated
  on a controlled timeline.
  Decision: keep `deepteam.v2` as a supported transition alias for now, but do
  not recommend it in new code or docs. Defer any deprecation until after a
  separate stabilization window, because the alias is low-cost and still useful
  for migration.

## Stabilization And Release Prep

- `DONE` Broaden stabilization coverage around the promoted package boundary:
  add public integration checks for top-level `deepteam` imports,
  `deepteam.builtins` registration, bounded legacy compat runs, and a public
  framework-wrapper fallback path.

- `DONE` Polish high-traffic docs for release consistency:
  README, `core-api`, `migration-guide`, `frameworks-introduction`, and
  `red-teaming-introduction` now consistently present:
  `deepteam` as the core API,
  `deepteam.builtins` as the shipped built-in home,
  and `red_team()` as a bounded compatibility/convenience surface.

- `TODO` Cut a release on the new boundary:
  publish the current package story as:
  `deepteam` = canonical core,
  `deepteam.builtins` = canonical shipped built-ins,
  legacy runtime = explicit exceptions only.
