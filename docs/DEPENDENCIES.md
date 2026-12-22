# Dependency refresh and compatibility review

## Toolchain and dependency refresh for 2.1.1

- **CPython 3.15.3** is the current 3.15 patch release (final in CPython's
  `v3.15.3` `patchlevel.h`; uv's managed build ships OpenSSL 3.5.10). It is a
  bugfix/security patch release with no C API changes relevant here: PyO3
  0.30.1 already supports final Python 3.15, so no binding changes are needed.
  `.python-version` pins 3.15.3 as the development interpreter; the supported
  range is unchanged at CPython 3.10–3.15 (`>=3.10,<3.16`).
- **Rust 1.100.1** (latest stable) is the build toolchain. Its changelog is a
  point release fixing a 1.100.0 regression in `Iterator` inference from the
  unstable `const Iterator` change; this project uses neither, so no code
  changes are required. Rust 1.89 remains the workspace MSRV, set by the
  RustCrypto AES dependency and verified by the MSRV CI job.
- **uv 0.14.0** makes its content-addressed cache the default and enforces
  index download-size limits and ZIP validation; neither affects this
  project's lockfile or builds, but `uv.lock` was regenerated with it.
- **Maturin 1.17.0** updates manylinux/musllinux policies, preserves Cargo's
  cache tag, hardens the PEP 517 backend, and handles Cargo 1.100's new
  intermediate-artifact layout. It is now the declared minimum and the
  CI/release pin.
- Direct Rust dependencies were checked on crates.io and already match the
  latest stable versions: PyO3 0.30.1, RustCrypto AES 0.9.4, Rayon 1.12.0,
  zeroize 1.9.2, Criterion 0.8.2. `cargo update` refreshed 12 compatible
  transitive dependencies in `Cargo.lock` (autocfg, cc, cipher, cpufeatures,
  find-msvc-tools, hybrid-array, libc, memchr, serde, serde_core,
  serde_derive, serde_json); no direct dependency changed.
- **GitHub Actions:** `softprops/action-gh-release` was updated from v3.0.6
  to v3.1.0 (verified-before-publish asset checks; inputs and defaults
  unchanged, and this workflow uploads one unique `dist/*` glob) and the
  `dtolnay/rust-toolchain` stable-branch pin was advanced (`toolchain`
  input became required upstream; every call site already sets it, and the
  MSRV job still requests 1.89.0 explicitly). The remaining action pins
  (checkout, setup-python, rust-cache, maturin-action, upload/download-artifact,
  gh-action-pypi-publish) already matched their latest upstream releases.

## Dependency refresh for 2.1.0

`zeroize` 1.9.2 is the runtime dependency update. It adds `zeroize_bytes`,
optimizes slice wiping, and uses `core::hint::black_box` in its optimization
barrier on targets without stable inline assembly. The existing `Zeroizing`
and `ZeroizeOnDrop` uses compile unchanged. The crate still supports Rust 1.85,
and the workspace passed its locked Rust 1.89 check.
[zeroize changelog](https://github.com/RustCrypto/utils/blob/zeroize-v1.9.2/zeroize/CHANGELOG.md)

The 13 changed transitive Rust dependencies are in Criterion's development
dependency graph. Their release notes and source changes were checked against
the locked feature set.

| Dependency | Update | Compatibility review |
| --- | --- | --- |
| anstyle | 1.0.14 → 1.0.15 | Metadata and lint cleanup. [Changelog](https://github.com/rust-cli/anstyle/blob/88429fc3375ea2fa02eefbb4951dd3d6eb92c319/crates/anstyle/CHANGELOG.md) |
| cc and find-msvc-tools | 1.11.2 → 1.12.0 and 0.1.15 → 0.1.16 | `cc` now honors `CPPFLAGS` and corrects MSVC named archives and ARM64EC linker flags. Tool discovery fixes null COM strings and enumeration handling. [cc changelog](https://github.com/rust-lang/cc-rs/blob/cc-v1.12.0/CHANGELOG.md) · [MSVC fix](https://github.com/rust-lang/cc-rs/pull/2119) |
| clap, clap_builder, and clap_lex | 4.6.7 → 4.6.10 for clap and clap_builder, 1.1.1 → 1.1.2 for clap_lex | Lower argument parsing overhead. Criterion leaves the affected derive features disabled. The clap_lex changes concern packaging and development dependencies. [Clap changelog](https://github.com/clap-rs/clap/blob/54fac10c7b2287eed9eff478105f86dc69aaf0a4/CHANGELOG.md) · [clap_lex changelog](https://github.com/clap-rs/clap/blob/db86ef6eccb2ed5ae16d3035982907692ecb10ef/clap_lex/CHANGELOG.md) |
| pin-project-lite | 0.2.17 → 0.2.19 | Replaces the yanked version and corrects validation of incompatible pinned-drop and projection options. [Changelog](https://github.com/taiki-e/pin-project-lite/blob/v0.2.19/CHANGELOG.md) |
| regex, regex-automata, and regex-syntax | 1.13.1 → 1.13.2, 0.4.18 → 0.4.19, and 0.8.11 → 0.8.12 | Fixes match boundaries, engine panics, alternation offsets, and parser and decoder edge cases. The unstable `Pattern` feature is disabled. [Changelog](https://github.com/rust-lang/regex/blob/4226f214c56e584304520adb9080bcc4c792390e/CHANGELOG.md) |
| walkdir | 2.5.0 → 2.5.1 | Improves symlink-cycle detection when following links above the root. [Upstream source](https://github.com/BurntSushi/walkdir/blob/c00aa730c3e58ebe9677052c5f123f80d53fc9ff/src/lib.rs) |
| zerocopy and zerocopy-derive | 0.8.63 → 0.8.66 | Corrects cast invariants, source-preserving errors, and a generated marker collision. [Release comparison](https://github.com/google/zerocopy/compare/v0.8.63...v0.8.66) |

The other direct dependencies and build tools already match the current stable
versions checked on crates.io and PyPI: RustCrypto AES 0.9.4, PyO3 0.30.1,
Rayon 1.12.0, Criterion 0.8.2, Maturin 1.16.0, and the patchelf Python
distribution 0.19.3.0. CPython 3.15.2 remains the development interpreter.
The uv 0.13.12 managed rebuild incorporates OpenSSL 3.5.10.
[uv release notes](https://github.com/astral-sh/uv/releases/tag/0.13.12)

`softprops/action-gh-release` 3.0.5 regenerates release notes on reruns with
`generate_release_notes: true`, including after manual edits, and
deduplicates overlapping asset matches. The workflow deliberately requests
generated notes and uses a single asset glob. The other action pins already
match current stable upstream refs. Actionlint 1.7.12 passed all workflows.
[Action release notes](https://github.com/softprops/action-gh-release/releases/tag/v3.0.5)

Local Linux validation passed Rustfmt, Clippy, Rust 1.89, and 30 tests each with
hardware and forced-software AES. Separately installed wheels passed 38 tests
on CPython 3.15.2 and 36 on 3.10.22, with two expected Python 3.12+ buffer-hook
skips on 3.10. The source distribution includes the refreshed lockfile and
typing files. Cargo Audit 0.23.0 reported zero vulnerabilities or warnings
across 93 locked crates against 1,597 advisories.
[RustSec database revision](https://github.com/RustSec/advisory-db/tree/9afcb8773b181437b23d6cb3bed67e416adb0e66)

## Refresh for 2.0.1

This update checked crates.io's authoritative sparse index and PyPI package
metadata for the latest non-yanked stable versions. GitHub Action releases and
their resolved commit pins were checked against the upstream repositories.
Prerelease interpreters/packages are not selected merely because they have a
higher version number. Rust 1.89 remains the minimum toolchain.

## Direct dependencies and build tools

| Dependency | Before | Selected | Relevant upstream changes and migration |
| --- | --- | --- | --- |
| RustCrypto AES | 0.9.3 | **0.9.4** | Compact software-backend round keys and an inline-related performance regression fix; public APIs and Rust 1.89 requirement remain compatible. Keep `zeroize` enabled. |
| PyO3 | 0.30.1 | 0.30.1 | Already latest. The 0.30 line supports final Python 3.15, removes Python 3.8 support and deprecates unsound buffer slice APIs. Bindings use buffer leases and snapshots rather than the deprecated slice APIs. |
| Rayon | 1.12.0 | 1.12.0 | Already latest. Includes an invalid-character-range correction. The earlier `repeatn` deprecation does not require a migration here; this project does not use it. |
| zeroize | 1.9.1 | 1.9.1 | Already latest. Includes opaque debug output and an uninitialized-read fix in an optimization-barrier fallback. Expanded keys and owned secret snapshots retain zeroization. |
| Criterion | 0.8.2 | 0.8.2 | Already latest. Benchmark fixes include unsupported-target `alloca` handling and uniform-distribution panic handling; its Rust 1.86 minimum fits this workspace. |
| Maturin | 1.16.0 | 1.16.0 | Already latest. Includes TLS/root-bundle fixes and Python 3.15 filename support. Development/CI installs pin this version; package builds retain the declared minimum. |
| patchelf Python distribution | 0.19.3.0 | 0.19.3.0 | Already latest on PyPI; used for Linux wheel tooling, not a Python runtime dependency. |

Release notes reviewed:

- [AES 0.9.4 changelog](https://github.com/RustCrypto/block-ciphers/blob/aes-v0.9.4/aes/CHANGELOG.md)
- [PyO3 0.30.1 changelog](https://github.com/PyO3/pyo3/blob/v0.30.1/CHANGELOG.md)
- [Rayon 1.12.0 release notes](https://github.com/rayon-rs/rayon/blob/v1.12.0/RELEASES.md)
- [zeroize 1.9.1 changelog](https://github.com/RustCrypto/utils/blob/zeroize-v1.9.1/zeroize/CHANGELOG.md)
- [Criterion 0.8.2 changelog](https://github.com/criterion-rs/criterion.rs/blob/criterion-v0.8.2/CHANGELOG.md)
- [Maturin 1.16.0 changelog](https://github.com/PyO3/maturin/blob/v1.16.0/Changelog.md)
- [patchelf PyPI metadata](https://pypi.org/pypi/patchelf/json)

## Compatible transitive updates

`cargo update` refreshed the following locked dependencies within the direct
dependencies' supported ranges. It did not force unrelated incompatible major
versions into the graph.

| Package | Before → after | Release-note finding |
| --- | --- | --- |
| bumpalo | 3.20.3 → 3.20.4 | Fixes undefined behavior for zero-sized allocations under multithreading, tracked as GHSA-j7wg-xg3h-2pr6. Present through the WASM benchmark dependency graph. |
| cc | 1.10.0 → 1.11.2 | GCC AddressSanitizer globals fix, reproducible CodeView and MSVC/`.cc` correctness changes. |
| inout | 0.2.5 → 0.2.6 | Corrects Stacked Borrows/Tree Borrows behavior. |
| itoa | 1.0.18 → 1.0.19 | Fixes a `no-panic` linking issue. |
| syn | 3.0.9 → 3.0.10 | Avoids rescanning failed operands in parsing. The separate compatible Syn 2 dependency remains resolved independently. |
| target-lexicon | 0.13.5 → 0.13.6 | Adds `arm64_32` Apple Watch architecture recognition and a z/OS host test. The release page has no narrative notes; the upstream source comparison was inspected. No migration is needed here. |

Sources:
[bumpalo](https://github.com/fitzgen/bumpalo/blob/3.20.4/CHANGELOG.md),
[cc](https://github.com/rust-lang/cc-rs/blob/cc-v1.11.2/CHANGELOG.md),
[inout](https://github.com/RustCrypto/utils/blob/inout-v0.2.6/inout/CHANGELOG.md),
[itoa](https://github.com/dtolnay/itoa/releases/tag/1.0.19),
[syn](https://github.com/dtolnay/syn/releases/tag/3.0.10), and
[target-lexicon source comparison](https://github.com/bytecodealliance/target-lexicon/compare/v0.13.5...v0.13.6).

Dependency release notes and checks do not replace an advisory scan or a review
of this project's mode code. Any historical scan recorded in AUDIT.md applies
to its stated lockfile/database, not automatically to this refreshed graph.

## Python 3.15.2

The package's Python range now includes CPython 3.10 through 3.15
(`>=3.10,<3.16`), with a Python 3.15 classifier and CI/release matrix entries.
Python 3.9 support was removed after GitHub's Ubuntu 26.04 runner migration:
the official setup-python manifest has no Python 3.9 build for that OS. The
manifest provides Ubuntu 26.04 x64/arm64 builds for every retained minor version,
so Python 3.10–3.15 can continue using the current runner. See the
[official interpreter manifest](https://raw.githubusercontent.com/actions/python-versions/main/versions-manifest.json).
CPython's official [`v3.15.2` tag](https://github.com/python/cpython/tree/v3.15.2)
resolves to `5e58eaad7c58df58dfa8ea549c87996e01dd1077`; its
[`patchlevel.h`](https://github.com/python/cpython/blob/v3.15.2/Include/patchlevel.h)
identifies a final 3.15.2 release. The development environment downloaded and
executed that interpreter. PyO3 0.30.1 and Maturin 1.16.0 already provide the
required 3.15 support, so no forward-compatibility bypass is needed.

Metadata, an available interpreter and configured CI are separate from a
passing native wheel test. See [AUDIT.md](AUDIT.md) for the actual extension
build/test results on each local interpreter. Free-threaded Python and the
3.16 prerelease are not added to the supported/tested matrix by this update.

## GitHub Actions

All actions retain immutable full commit pins. This update advances:

| Action | Selected version/pin | Review |
| --- | --- | --- |
| `softprops/action-gh-release` | 3.0.4, `8a0cd651e5b2365bd640854a3fa5dfc70e4875f3` | Upstream describes maintenance with updated dependencies; `action.yml` inputs/outputs remain unchanged. |
| `dtolnay/rust-toolchain` | stable, `39008827e6b4319a349e9a42dfc90579dd25f1ca` | Latest stable-branch pin; action definition is unchanged. The MSRV job still explicitly requests and verifies Rust 1.89.0. |

Already-current pins were retained for checkout 7.0.1, setup-python 7.1.0,
rust-cache 2.9.3, maturin-action 1.51.0, upload-artifact 7.0.2,
download-artifact 8.0.2 and PyPI publishing 1.14.3. The Python wheel matrix gains
3.15; the release artifact check now expects 30 wheels and one source
distribution. Wheel smoke tests exercise the additive CBC streaming API
against an independent NIST vector.

[action-gh-release 3.0.4 notes](https://github.com/softprops/action-gh-release/releases/tag/v3.0.4)
and the pinned workflow files record the exact action selections. YAML and
embedded Python were parsed, and Actionlint 1.7.9 passed all three workflow
files. `cargo fetch --locked` and `uv lock --check` also passed during the
refresh. These local checks do not claim that the expanded GitHub OS/ARM
matrix or a release publication has run.
