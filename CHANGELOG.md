# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-11-08

### Added
- Initial release of Kyanite: Sub-Microsecond Deterministic Snapshot Fuzzing Harness in Zig.
- Dirty page bitmask tracking with granular 4096-byte page rollback.
- In-memory target isolation avoiding process fork() overhead.
- Deterministic AFL-style mutation engine (bitflips, byte arithmetic, random mutations).
- High-throughput execution harness capable of over 2,000,000 snapshot resets per second.
