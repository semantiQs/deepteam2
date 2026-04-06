# Release Prep

This repo is ready for a release that promotes the flipped package boundary:

- `deepteam` is the canonical core API
- `deepteam.builtins` is the canonical home for shipped built-in specs
- legacy runtime behavior is bounded to explicit exceptions only

## Recommended Version

- `2.0.0`

Reason:

- `deepteam.v2` was removed entirely rather than kept as a compatibility alias
- that is a breaking import-surface change, even if no meaningful users are
  expected to depend on it

## Validation Snapshot

- `source .venv/bin/activate && pyright`
- `source .venv/bin/activate && PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 pytest -s deepteam/tests/test_v2/test_builtins.py deepteam/tests/test_v2/test_frameworks.py deepteam/tests/test_v2/test_compat.py deepteam/tests/test_v2/test_red_teamer_integration.py deepteam/tests/test_v2/test_public_api.py`

Current expected result:

- `pyright`: `0 errors, 0 warnings, 0 informations`
- focused pytest: passing

Current expected warnings:

- `PytestCollectionWarning` for `deepteam.results.TestCaseResult`
- `PytestCacheWarning` in restricted environments that cannot write `.pytest_cache`

## Release Boundary

Promote these as canonical:

- `deepteam.Runner`
- `deepteam.RunPlan`
- `deepteam.RunConfig`
- `deepteam.Registry`
- `deepteam.create_default_registry()`
- `deepteam.create_builtin_registry()`
- `deepteam.builtins`

Frame this as compatibility:

- `deepteam.red_team()`

## Messaging

Recommended release notes points:

1. `deepteam` is now the primary core API for new integrations.
2. `deepteam.builtins` is now the primary authoring and registration home for shipped built-ins.
3. `deepteam.v2` has been removed after the package flip; use top-level `deepteam` imports instead.
4. `red_team()` remains available for framework-driven runs, custom vulnerabilities, and other explicit compatibility cases.

## Post-Release Reassessment

After one release cycle, reassess whether the remaining legacy compatibility
surface should be reduced further.
