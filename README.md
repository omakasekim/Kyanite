# Kyanite

Kyanite is a deterministic snapshot fuzzing harness and page-dirty rollback engine written in pure Zig.

## Overview

Traditional fuzzers rely on `fork()` or process restarts to reset execution state between test cases, introducing significant kernel context-switch latency. Kyanite runs target functions in its own process, gives them a page-aligned block of memory for their state, and tracks the changed pages in a bitmask.

After each execution, Kyanite copies back only the pages that were changed, which takes about 40 ns per page (see Performance).

**What it does not do.** Targets are Zig functions compiled into the program: the four built-in demo targets on the command line, or your own through the library. It cannot fuzz an existing binary. The memory block is not a security boundary: a target reports a crash by returning it, and a real memory fault or panic in a target ends the whole process. State that a target keeps outside the block is not rolled back.

## Architecture

- **Page-Aligned Sandbox**: Manages master baseline and mutable work memory regions aligned to 4096-byte page boundaries.
- **Dirty Bitmask Tracking**: Compact `[MAX_PAGES / 64]u64` bitfields record altered pages during execution.
- **Forkless Sub-Microsecond Reset**: Uses `ctz` (count trailing zeros) bit-traversal to copy back only modified pages, skipping clean memory.
- **Deterministic Mutator**: Seeded pseudo-random bit and byte mutator producing bitflips, arithmetic operations, and byte replacements.

## Performance

`kyanite bench` on an Apple M4 (ReleaseFast, 16 pages):

| Measurement | Result |
| --- | --- |
| Write and rollback, 1 changed page | about 43 ns |
| Write and rollback, 4 changed pages | about 170 ns |
| Rollback that compares every page (`--audit`) | about 1.4 us |
| Full coverage-guided loop on `tlv` | about 4,000,000 executions per second |

## Building

```bash
# Run unit tests
zig build test

# Build optimized binary
zig build -Doptimize=ReleaseFast
```

## Usage

```bash
# Run 100,000 snapshot executions
./zig-out/bin/kyanite fuzz 100000
```

## Coverage-Guided Fuzzing (0.2.0)

Version 0.2.0 turns the rollback engine into a complete coverage-guided fuzzer.

- **Edge coverage**: targets report locations through an `ExecContext`; transitions are hashed
  into a 64 KiB map of saturating 8-bit counters, bucketed into the AFL hit-count classes
  (1, 2, 3, 4-7, 8-15, 16-31, 32-127, 128+). Inputs that reach a new edge or a new bucket join the
  corpus. Reset and classification only touch the edges hit in the current execution.
- **Corpus scheduler**: the smallest input per edge is top-rated, a greedy pass marks a favoured
  set that covers every edge, selection skips most non-favoured entries, and fresh, favoured and
  coverage-rich entries get more havoc rounds.
- **Havoc mutator**: 17 seeded operators (bit/byte/word flips, 8/16/32-bit arithmetic in both
  endiannesses, interesting values, block delete/clone/insert/overwrite, splicing, dictionary
  insert/overwrite), stacked 1 to 16 deep, with no allocation per mutation.
- **Crash triage**: crashes and hangs are deduplicated by kind and crash site, keeping the smallest
  reproducer; `--minimize` reduces each one with ddmin, a block-removal sweep and byte
  canonicalization until it is 1-minimal (removing any byte loses the bug), or until 100,000
  executions are spent; only finished ones are reported as minimized.
- **Hang detection**: targets consume a step budget (4096 by default) and report a hang when it
  runs out.
- **Exact rollback under hostile targets**: `writeTracked` rejects out-of-bounds and overflowing
  writes and marks every page a write straddles; `--audit` compares every page after rollback and
  repairs pages a target changed without marking them.
- **Persistence**: `--corpus DIR` loads seeds (sorted by name, so runs are reproducible) and saves
  the corpus; `--crashes DIR` stores reproducers as `crash-s<site>-<hash>` and
  `hang-s<site>-<hash>`. Both are written while the run is going, so an interrupted run keeps them.
- **Determinism**: the same seed, options, seeds and execution budget give the same corpus and
  findings.

Built-in targets (`kyanite targets`):

| Target | Behaviour |
| --- | --- |
| `magic` | byte-by-byte comparison with `KYAN1TE!`, crash on a full match |
| `tlv` | type-length-value interpreter: record overflow (site 3), division by zero (site 4), unbounded loop reported as a hang (site 5) |
| `scribble` | writes into the sandbox without dirty tracking, to exercise `--audit` |
| `auth_state` | toy login handshake with three planted bugs: access without proof (site 101), a name cut at 63 bytes (site 102), a replaced name (site 103). A demo, not a real login service |

### Commands

```bash
zig build -Doptimize=ReleaseFast
K=./zig-out/bin/kyanite

# List targets and print the version
$K targets
$K --version

# Fuzz the tlv target with its built-in tokens, persist corpus and minimized findings
$K run --target tlv --iters 200000 --auto-dict --corpus corpus --crashes crashes --minimize

# Resume from the saved corpus with machine-readable statistics
$K run --target tlv --iters 50000 --auto-dict --corpus corpus --json

# Replay reproducers (exit status 1 if any input crashes or hangs) and minimize one by hand
$K replay --target tlv crashes/*
$K minimize --target tlv --out small.bin crashes/crash-s3-*

# Coverage feedback alone climbs the 8-byte magic comparison; a dictionary makes it immediate
$K run --target magic --iters 3000000 --stop-on-crash
printf 'kw="KYAN1TE!"\n' > magic.dict
$K run --target magic --iters 5000000 --stop-on-crash --dict magic.dict --seed 7

# Blind mutation baseline with the same budget
$K run --target magic --iters 3000000 --no-coverage

# Audit mode against a target that bypasses dirty tracking
$K run --target scribble --iters 20000 --audit --pages 4

# Throughput: rollback, audited rollback and the full fuzz loop
$K bench --iters 1000000 --dirty 4
$K bench --iters 200000 --json
```

On an Apple M-series machine (ReleaseFast) the full coverage-guided loop on `tlv` runs at roughly
4 million executions per second, `magic` is solved in about 305,000 executions without a
dictionary and 16 with one, while the blind baseline does not solve it within 3,000,000.
Numbers depend on hardware.

### Library use

```zig
const kyanite = @import("kyanite");
var f = try kyanite.fuzzer.Fuzzer.init(gpa, kyanite.target.find("tlv").?, .{ .seed = 1 });
defer f.deinit();
try f.addSeed("\x01\x02KY");
try f.run(100_000);
try f.minimizeFindings(100_000);
```

Add the module in your `build.zig`, with Kyanite as a dependency of that name:

```zig
const dep = b.dependency("kyanite", .{ .target = target, .optimize = optimize });
exe.root_module.addImport("kyanite", dep.module("kyanite"));
```

A custom target is a `fn (ctx: *ExecContext, input: []const u8) FuzzResult` that calls
`ctx.edge(id)` at interesting branches, writes sandbox memory through `ctx.write`, and returns
`ctx.crash(site)` or `ctx.hang(site)`.

The `SnapshotEngine` API from 0.1.0 (`init`, `capture`, `markPageDirty`, `rollback`,
`executeOnce`) is unchanged.

## License

MIT License. Copyright (c) 2026 Jeong Hoon Kim.
