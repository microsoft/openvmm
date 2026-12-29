# OpenVMM Repository

OpenVMM is a modular, cross-platform Virtual Machine Monitor (VMM) written in Rust.
This repository is home to both OpenVMM and OpenHCL (a paravisor).
Documentation lives in `Guide/` and is published at https://openvmm.dev.

## Build & Setup

Restore required dependencies before building for the first time:
```bash
cargo xflowey restore-packages
```

The project supports cross-compilation for `x86_64` and `aarch64`.
OpenHCL can only be built from Linux (WSL2 counts).
For cross-compilation from WSL2 to Windows, see
`Guide/src/dev_guide/getting_started/cross_compile.md` and source
`. ./build_support/setup_windows_cross.sh`.

## API Design

- Avoid multiple positional `bool` parameters in functions and constructors.
  Call sites should show what each choice means without requiring the reader
  to inspect the signature.
- Prefer small, named constructors for distinct creation modes, such as
  `new_primary(...)` and `new_secondary(...)`, rather than one constructor
  controlled by flags. Each constructor should take only the inputs its mode
  needs. Share implementation internally where useful.
- Use a descriptive enum when a value selects a mode at runtime. Keep booleans
  for independent on/off properties, not for encoding modes.
- Do not replace flag lists with a general-purpose builder or configuration
  framework when a few named constructors suffice.

## Protocol Buffers Enums

For `.proto` changes (including gRPC/ttrpc), read and follow the
[Protocol Buffers enum conventions](instructions/protobuf.instructions.md).

## Commit Messages and PR Titles

Use `<area>: <short description>` for commit subject lines (the first line of
the message) and PR titles. Choose an area that identifies the affected
component or subsystem, and keep the description concise.

## Git Commit Rules

- **Never amend commits that have already been pushed without express
  permission from the user.** Make new commits instead. PRs are
  squash-merged, so a clean history is unnecessary.
- Rebasing onto `main` to resolve conflicts is fine, but do not use
  `git commit --amend`, `git rebase -i`, or `git push --force` to clean
  up history on already-pushed commits.

## Validation

During development, run the smallest relevant checks and focused tests.
Broaden validation when the change or the results require it.

For Markdown-only changes, check the affected content, links, and front matter.
Run relevant documentation checks when changing executable examples or book
structure. Do not run unrelated Rust package checks or tests.

**Before committing Rust changes**, identify each modified package and run:

1. `cargo check -p <package-name>`
2. `cargo clippy --all-targets -p <package-name>`
3. `cargo doc --no-deps -p <package-name>`
4. `cargo nextest run --profile agent -p <package-name>` — if nextest is not
   installed, use `cargo test -p <package-name>`.
   For integration tests that require external artifacts, use their repository
   build/test workflow instead of either direct runner command.
   For the `vmm_tests` package, use a focused
   `cargo xflowey vmm-tests-run --filter "test(my_test_name)"` selection
   and load the `vmm-tests` skill for the required workflow.

**Before every commit**, including Markdown-only changes, run
`cargo xtask fmt --fix` last. Inspect its diagnostics and the resulting diff;
fix remaining reported issues and re-run until no errors remain. Do not run
individual `--pass` commands afterward.

These validation requirements do not authorize a commit or push. Do not include
or overwrite unrelated edits, including edits within files you changed. Review
formatter changes before keeping them.

## Device Worker Cancellation

When changing `TaskControl` workers or forwarded VMBus device workers, read the
worker cancellation guide in `support/task_control/src/lib.rs`. Follow its
wrapping examples and check-placement rules, including nested loops and
preservation of accepted work.

## Trust Boundaries & Safety

Both OpenVMM and OpenHCL process data from untrusted sources. Code must
**never panic** on untrusted input.

- **OpenVMM does not trust the guest** — code must not panic on any guest input
- **OpenHCL does not trust the root** — code must not panic on any root input
- **OpenHCL does not trust the VTL0 guest** — the attack surface is subtle and needs human review

**Error handling across trust boundaries:**
- Use `thiserror` for typed error enums at library/API boundaries and
  protocol-facing code
- Use `anyhow` with `.context("...")` for application-level plumbing and
  context propagation
- Never `.unwrap()` or `.expect()` on data that crosses a trust boundary
- For protocol/hardware enums where unknown values must round-trip without
  panicking, use the `open_enum!` macro instead of a normal Rust `enum`
- Rate-limit trace events that can be triggered repeatedly by guest
  interactions — use `tracelimit::warn_ratelimited!` (or `error_ratelimited!`,
  `info_ratelimited!`) instead of bare `tracing::warn!` etc.

**Other safety rules:**
1. Avoid `unsafe` code
2. Avoid taking new external dependencies, especially those that significantly increase binary size
3. Several OpenHCL crates (e.g., `minimal_rt`, `openhcl_boot`, `sidecar`,
   `host_fdt_parser`) must support `no_std` builds. In particular,
   `minimal_rt` and `host_fdt_parser` are unconditionally `no_std`, and
   `openhcl_boot` and `sidecar` use `cfg_attr(minimal_rt, no_std, no_main)`.
   Do not introduce `std`-only dependencies or APIs into code that is
   compiled for the `minimal_rt` configuration in these crates
4. Prefer `assert!` over `debug_assert!` for internal invariants — the
   performance cost is negligible in nearly all code, and catching invariant
   violations in release builds is more valuable. The project follows a
   "fail fast" philosophy: crash immediately on broken invariants rather
   than letting the process continue in an undefined state where bugs are
   harder to diagnose. (This does not apply to untrusted input — use error
   handling at trust boundaries, not assertions.)

## Testing

Run tests with cargo-nextest using the `agent` profile, which suppresses
output for passing tests and only shows slow/failing tests:
```bash
cargo nextest run --profile agent -p <package-name>
```

**Do NOT pipe test output to `grep`, `tail`, or other filters.** The `agent`
profile already minimizes output. Piping hides failures and makes hangs
invisible.

For VMM test validation during development, use `cargo xflowey vmm-tests-run`:
```bash
cargo xflowey vmm-tests-run --filter "test(my_test_name)"
```
This automatically discovers artifacts, builds dependencies, and runs tests.
Load the `vmm-tests` skill for artifact handling, `--dir` requirements, and
cross-compilation. See `Guide/src/dev_guide/tests/vmm.md` for details.

- **Unit tests** — spread throughout crates in `#[cfg(test)]` blocks.
  Should be fast, isolated, and not require root/administrator access.
  Add `use test_with_tracing::test;` in test modules so that `tracing`
  is initialized and traces appear in test output.
- **VMM tests** — integration tests in `vmm_tests/` using the petri
  framework (requires additional setup).
- Mark tests requiring special setup with `#[ignore]`.
- Assess documentation impact using
  `.github/instructions/doc-code-sync.instructions.md`; a Guide edit is not
  always needed.
- **CI failures** — to investigate failing CI checks on a PR, load the
  `openvmm-ci-investigation` skill.

### Unit-test coverage: evidence, not a goal

When changing unit-testable Rust behavior or assessing its tests on Linux x64
or ARM64, use focused local coverage to check which production paths the
selected tests exercise. Setup, scope, and diagnostics are documented in
`Guide/src/dev_guide/tests/unit.md#local-coverage`.

```bash
cargo xflowey unit-test-coverage -p <package> --base <review-base> --install-missing-deps
python3 repo_support/unit_test_coverage.py query --changed
```

Choose affected packages explicitly and the base appropriate to the review.
For tasks that seek existing test gaps, collect those packages and use
`query --gaps`; its ranking measures missing-line count, not behavioral risk.
Use file/range queries to inspect covering tests and prioritize important
requirements, regressions, boundaries, and realistic error paths.

- **Test behavior, not execution counts.** Inspect existing assertions before
  adding tests. Add or strengthen tests to close a specific gap in protection
  of a requirement or invariant, not merely to execute uncovered code. Choose
  inputs and assertions that distinguish correct behavior from a meaningful
  incorrect result. Ground expected results in the requirement rather than
  merely repeating the implementation. Property and invariant tests qualify;
  a specific known bug is not required. For bug fixes, verify that the
  regression test fails without the fix and passes with it where feasible.
  Do not add tests when existing assertions already protect the behavior.
- **Review test protection, not coverage counts.** Inspect existing inputs
  and assertions before requesting additional tests. Use focused coverage
  and covering-test queries, when available, to locate relevant tests.
  Request new or stronger tests for a specific gap in behavioral protection.
  When flagging a weak test, identify a meaningful incorrect result its
  assertions would miss. Before recommending removal, explain what
  protection would be lost and what protection remains, or why the test
  checks no meaningful behavior. Overlapping line coverage does not prove
  redundancy; unchanged line coverage does not make a test useless.
- **Do not optimize for 100%.** There is no percentage target or coverage
  gate. Do not add tests that merely execute lines, weaken assertions, hide
  code through exclusions or configuration changes, or alter sound production
  code solely to improve the score. Do not expose internals, remove defensive
  checks, or add artificial production seams merely to manufacture coverage.
  Legitimate refactoring must have an independent design or correctness reason.
- **Accept and explain useful limits.** Leave justified gaps in defensive,
  platform-specific, or VM-dependent paths rather than creating unnatural
  tests. Stop when the relevant behavioral risks are adequately tested, not
  when the counters reach a target. Coverage supplements, not replaces,
  appropriate integration/VM tests, review, and reasoning.
- **Report the actual evidence.** State package/filter and target scope,
  collection completeness, test outcome, and remaining production gaps.
  Passing-attempt evidence is distinct from failed-test execution; unmeasured
  or unclassified code is not proven covered or uncovered. Do not narrow the
  selection merely to present a better score or claim a focused run covers
  other platforms or the workspace.
- **Keep results current.** Recollect after edits. `--allow-stale` is for
  labeled historical inspection, not validation of the current change.
  If collection is unavailable or unrepresentative, report that limitation
  and use suitable tests instead of claiming coverage.

## Rust Edition

This project uses the **Rust 2024 edition** (`edition = "2024"` in root
`Cargo.toml`).

## Coding Conventions

When writing or reviewing Rust code, read and follow the
[OpenVMM coding conventions](../Guide/src/dev_guide/contrib/code.md),
including conventions not enforced by rustfmt.

## Common Pitfalls

- **`guest_arch` not `target_arch`**: For guest-architecture-specific code,
  use `cfg(guest_arch = "x86_64")` — **not** `cfg(target_arch = "x86_64")`.
  The VMM can run guests of a different architecture than the host. Using
  `target_arch` will fail CI.
- **Workspace dependencies**: All dependency versions are centralized in
  the root `Cargo.toml`. In crate `Cargo.toml` files, use
  `dep_name.workspace = true` — not inline version specifiers. Add new
  dependencies to `[workspace.dependencies]` in the root first.
- **Pipeline YAMLs are auto-generated**: Files under `ci-flowey/` (e.g.,
  `openvmm-pr.yaml`) are generated by the flowey framework — do not
  hand-edit them. Run `cargo xflowey regen` to regenerate.
- **flowey nodes**: Use `flowey::shell_cmd!` and `rt.sh` inside flowey
  nodes — not `xshell::cmd!` or `xshell::Shell::new`.
