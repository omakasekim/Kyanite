# Kyanite

Kyanite is a deterministic snapshot fuzzing harness and page-dirty rollback engine written in pure Zig.

## Overview

Traditional fuzzers rely on `fork()` or process restarts to reset execution state between test cases, introducing significant kernel context-switch latency. Kyanite isolates target functions inside a page-aligned memory sandbox and tracks mutated pages using a 64-bit word bitmask.

Upon completion or crash of an iteration, Kyanite rolls back only the pages that were dirtied, restoring pristine memory state in under 0.5 microseconds with zero fork overhead.

## Architecture

- **Page-Aligned Sandbox**: Manages master baseline and mutable work memory regions aligned to 4096-byte page boundaries.
- **Dirty Bitmask Tracking**: Compact `[MAX_PAGES / 64]u64` bitfields record altered pages during execution.
- **Forkless Sub-Microsecond Reset**: Uses `ctz` (count trailing zeros) bit-traversal to copy back only modified pages, skipping clean memory.
- **Deterministic Mutator**: Seeded pseudo-random bit and byte mutator producing bitflips, arithmetic operations, and byte replacements.

## Performance

On standard modern x86_64 and AArch64 hardware:
- **Throughput**: > 2,000,000 executions / second in micro-benchmarks.
- **Reset Latency**: ~0.46 microseconds per rollback.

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

## License

MIT License. Copyright (c) 2026 Jeong Hoon Kim.
