# AGENTS.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Build Commands

### Prerequisites
- Install protocol buffer compiler: `sudo apt install -y protobuf-compiler` (Linux) or `brew install protobuf` (macOS)

### Core Build Commands
- `make all` - Build all components (Rust binaries + C-based vtysh CLI)
- `make zebra` - Build only the main zebra daemon with tokio tracing
- `make console` - Build and run zebra with tokio unstable features
- `make install` - Build release binaries and install them on the host: `zebra-rs`, `vtyctl`, `vtyhelper` to `/usr/bin` with the required network caps, the `vtypam` PAM helper to `/usr/sbin` with its own caps, and the YANG schemas to `/usr/share/zebra-rs/yang` (uses `sudo`). **BDD does not need it** (see Testing), and it replaces what a `zebra-rs` already on the host runs from — the packaged service, or another worktree's install — so run it only when a host install is what was asked for.
- YANG model search path priority: `--yang-path` argument → `~/.zebra-rs/yang` → `/usr/share/zebra-rs/yang`

### Development Commands
- `make run` - Build with release profile, set capabilities, and run zebra daemon
- `make cap` - Set network capabilities on debug build for raw socket access
- `make -C vty` - Build the vty CLI component (GNU bash 5.2 + vtysh patches; first run downloads bash-5.2 tarball into `~/.cache/zebra-rs/`). Final binary: `vty/build/vty`.

### Testing

**Unit / integration (cargo)** — the default for verifying code changes:
- `cargo test --workspace --exclude bdd` - Rust unit + integration tests.
- `cargo test -p <crate>` - Targeted tests for a single crate.

CI is the source of truth for full-suite results.

**BDD (cucumber) integration tests** live in `bdd/` and drive real `zebra-rs` daemons inside Linux network namespaces (`sudo ip netns exec … zebra-rs …`). They run **this worktree's build**, staged into `bdd/.stage/`, and read nothing under `/usr`.

> **Do not `make install` for BDD.** Every `make -C bdd <target>` runs `stage` first: it builds `zebra-rs`, `vtyctl`, `vtyhelper` and `pfcp-inject` (release profile) and copies them, with this worktree's YANG schemas, into `bdd/.stage/{bin,share/zebra-rs/yang}`. The harness puts the staged `bin/` first on `PATH` for every in-namespace command and starts each daemon with `--yang-path` on the staged schemas (`bdd/src/toolchain.rs`). So a run through make cannot test a stale binary or schema, and two worktrees do not clobber each other.

Workflow:
1. `make -C bdd <target>` - stage, then run a scenario set. Each target maps to a cucumber `--tags "@<tag>"` filter; see `bdd/Makefile` for the full list. Examples:
   - `make -C bdd ibgp` / `ebgp` / `rr` - BGP basics
   - `make -C bdd isis` - all IS-IS scenarios
   - `make -C bdd ospfv2_nssa`, `make -C bdd bgp_unnumbered_neighbor`, …
   - `make -C bdd all` (or plain `make -C bdd`) - the entire suite (`--concurrency=32`)
2. `make -C bdd open` - regenerate and open the Allure HTML report (needs the `allure` CLI).

Staging:
- `make -C bdd stage` - stage without running anything.
- `PROFILE=debug make -C bdd <target>` - stage the debug build instead: faster to build and fine for control-plane features; the timing-sensitive convergence scenarios expect the default release build.
- `make -C bdd unstage` - remove `bdd/.stage`. Without it the harness falls back to the host-global install (`/usr/bin`, `/usr/share/zebra-rs/yang`).
- Every run prints the toolchain it resolved, `toolchain: staged at …/bdd/.stage (zebra-rs N bytes)` or `toolchain: host-global …`. Read that line first when a failure looks like a stale binary or an unknown config key.
- The cradle engine is not staged: the daemons are given the packaged `/usr/bin/cradle`, or `$ZEBRA_CRADLE_BIN` when it is set. The run header warns when its version is not the one in `cradle-version`.
- fd.io VPP is not staged either, and is optional: only the features tagged `@vpp` (`make -C bdd vpp_baseline`) need it. They run the packaged `/usr/bin/vpp`, or `$ZEBRA_VPP_BIN` when it is set (`vppctl` is taken from the same directory), with the plugins in `$ZEBRA_VPP_PLUGIN_PATH` for a VPP that is not installed. `make -C bdd all` leaves the `@vpp` features out on a host where that `vpp` does not exist; run by their own target there, they fail at the first VPP step with the names of the variables.

Run an arbitrary tag, or a tag expression (`and`, `or`, `not`), directly: `make -C bdd stage && (cd bdd && cargo test --test cucumber -- --concurrency=1 --tags "@<tag>")`. A direct `cargo test --test cucumber` does **not** stage: it runs whatever `bdd/.stage` already holds, which may be an older build, or the host-global install when there is no `bdd/.stage`. Set `BDD_KEEP=1` to leave namespaces/daemons up for inspection after a run (e.g. `BDD_KEEP=1 make -C bdd ospf_clear_neighbor`). BDD uses `sudo` for the namespaces, so run it where sudo is non-interactive.

Every BDD feature that creates namespaces/daemons must end with a `Scenario: Teardown topology` that stops zebra-rs in each namespace, deletes each namespace, and asserts `the test environment should be clean` (mirror an existing feature such as `bgp_allowas_in.feature`). Don't rely on the next run's `Given a clean test environment` to sweep leftovers — tear down explicitly so processes/namespaces don't leak between features in one run.

**Debugging a BDD scenario — conditional tracing.** zebra-rs has runtime trace toggles (no rebuild needed) for BGP, IS-IS, OSPF/OSPFv3, RIB, and FIB. See the `bdd-tracing` skill (`.claude/skills/bdd-tracing/SKILL.md`) for the category list, the YAML config spellings, and where the trace logs land.

The older bash CLI tests under `vty/build/tests/` (created by `make -C vty`, run via `vty/build/tests/run-all`) remain for vtysh-level checks.

## Development Rules

- Create a feature git branch when starting any new development or source-code change.
- Run `cargo fmt --all` (or `make format`) after changing any `*.rs` file.
- Put test files in a `tests/` directory of their source directory, never beside the code as `*_tests.rs`: e.g. `bgp/tests/igp_metric.rs`, attached by its parent with `#[cfg(test)] #[path = "tests/igp_metric.rs"] mod igp_metric_tests;` so `use super::*` still reaches private items.
