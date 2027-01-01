# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.4.1] - 2027-01-02

### Fixed
- `--corpus` and `--crashes` refused a symbolic link to an existing directory with `NotDir`.

## [0.4.0] - 2026-12-24

### Added
- `run` saves corpus entries and findings while it is going, so an interrupted run keeps them. A finding still has one file: a smaller reproducer replaces the earlier one. The library offers the same hook as `Config.observer`.
- The package exports a Zig module named `kyanite`; before, other projects could not import the library.
- `minimize` tells when it stopped at `--max-tests`; the JSON has a `complete` field.

### Fixed
- When memory ran out while adding a corpus entry, the entry was freed twice. Loading a corpus directory leaked the file names in the same situation.
- A very large `--iters` overflowed: the run stopped at once in release builds and crashed in Debug.
- A failed write to the corpus or crash directory left a cut-off file under the name of the complete input, and later saves kept it. Files now appear only when complete.
- A `--crashes` directory that cannot be created is reported before the run instead of after it, when the findings were lost.
- Findings were called minimized although the test budget had run out.
- When the default seed crashed the target, the fallback entry was recorded with the edges of the crash.
- Dictionary escapes such as `\x+4` were accepted.
- `replay` and `minimize` refused inputs of exactly 1 MiB, which `run` accepts.
- `fuzz` with an invalid number ran 100,000 iterations instead of reporting it. Unknown commands are named, `--help` prints to standard output, and write errors name their cause.

### Changed
- README: measured rollback times, and a clear statement of what the sandbox does not protect against.

## [0.3.0] - 2026-12-20

### Added
- `auth_state` demo target: a toy login handshake with three planted bugs (empty auth with a long name is let in, names are cut at 63 bytes, a second name replaces the first), for trying the fuzzer on stateful input. It does not test a real login service.

## [0.2.0] - 2026-11-20

### Added
- Coverage-guided fuzzing (`src/coverage.zig`, `src/fuzzer.zig`): a 64 KiB map of saturating
  8-bit edge counters with AFL hit-count buckets, a virgin map that detects new edges and new
  buckets, and sparse reset/classify that only touches the edges hit in the current execution.
- Corpus scheduler: per-edge top-rated entries (smallest input), greedy favoured-set culling,
  round-robin selection that skips most non-favoured entries, and an energy function based on
  freshness, favour, edge richness and depth. Runs are deterministic for a given seed.
- Havoc mutator (`mutator.Havoc`) with 17 operators: bit, byte and word flips, 8/16/32-bit
  arithmetic in both endiannesses, interesting values, block delete/clone/insert/overwrite,
  splicing with another corpus entry, and dictionary token insert/overwrite. Mutation works in a
  fixed-capacity buffer and never allocates.
- AFL-style dictionary parser (`name="value"`, `\xNN`, `\\`, `\"` escapes) that rejects malformed
  or oversized tokens.
- Crash and hang deduplication by signature (kind plus crash site, or the classified path when no
  site is reported), keeping the smallest reproducer per signature.
- Input minimization (`src/minimize.zig`): ddmin, a sliding block-removal sweep for misaligned
  records, and byte canonicalization, repeated until stable; results are 1-minimal.
- On-disk corpus and findings (`src/corpus_dir.zig`): content-hash file names, idempotent saves,
  name-sorted deterministic loading, and skipping of hidden, non-regular and oversized files.
- Snapshot engine: `writeTracked` (bounds- and overflow-checked writes that mark every page they
  touch), `markRangeDirty`, `dirtyCount`, `firstDivergentPage`, and `auditRollback`, which
  repairs pages a target modified without marking them dirty.
- Built-in instrumented targets: `magic` (8-byte comparison), `tlv` (record overflow, division by
  zero, unbounded loop detected as a hang through a step budget) and `scribble` (untracked writes).
- CLI subcommands `run`, `bench`, `replay`, `minimize`, `targets` and `--version`, with `--json`
  output for `run`, `bench`, `replay`, `minimize` and `targets`. `replay` exits with status 1 when
  any input crashes or hangs. The `fuzz` benchmark is unchanged.
- Tests for exact rollback after hostile writes (page-straddling, out-of-bounds and overflowing
  offsets, untracked writes, random property tests over two dirty-mask words), mutator
  determinism and length invariants, dictionary error handling, minimizer 1-minimality,
  coverage-guided versus blind fuzzing, deduplication, determinism and persistence.
- CI runs a CLI smoke test.

### Fixed
- `SnapshotEngine.capture` now resynchronises the whole work region with the baseline, so stale
  writes beyond a short captured state no longer survive a capture.
- CI pinned `mlugg/setup-zig` to a commit that does not exist; it now uses v2.2.1 by full SHA.
- The usage text no longer claims userfaultfd, which the engine does not use.

## [0.1.0] - 2026-11-08

### Added
- Initial release of Kyanite: Sub-Microsecond Deterministic Snapshot Fuzzing Harness in Zig.
- Dirty page bitmask tracking with granular 4096-byte page rollback.
- In-memory target isolation avoiding process fork() overhead.
- Deterministic AFL-style mutation engine (bitflips, byte arithmetic, random mutations).
- High-throughput execution harness capable of over 2,000,000 snapshot resets per second.
