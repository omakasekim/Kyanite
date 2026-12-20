# Kyanite

결정론적 스냅샷 퍼징 하네스 및 페이지 더티 롤백 엔진 (Deterministic Snapshot Fuzzing Harness & Page-Dirty Rollback Engine)

순수 Zig로 작성된 결정론적 스냅샷 퍼징 하네스이자 페이지 단위 더티(dirty) 롤백 엔진입니다.

[English Documentation](README.md)

## 개요

기존 퍼저는 테스트 케이스 간 실행 상태를 재설정하기 위해 `fork()` 또는 프로세스 재시작에 의존하므로 심각한 커널 컨텍스트 스위칭 지연을 초래합니다. Kyanite는 타깃 함수를 페이지 정렬 메모리 샌드박스 내부로 격리하고 64비트 워드 비트마스크를 사용하여 변경된 페이지만을 정밀하게 추적합니다.

테스트 이터레이션이 완료되거나 크래시가 발생하면, Kyanite는 오염된(dirtied) 페이지만을 복원하여 fork 오버헤드 없이 0.5마이크로초 미만의 시간 내에 초기 메모리 상태로 롤백합니다.

## 아키텍처

- **페이지 정렬 샌드박스 (Page-Aligned Sandbox)**: 4096바이트 페이지 경계에 완벽히 정렬된 마스터 기준 영역과 가변 작업 메모리 영역을 관리합니다.
- **더티 비트마스크 추적 (Dirty Bitmask Tracking)**: 실행 도중 변경된 페이지를 고밀도 `[MAX_PAGES / 64]u64` 비트필드로 기록합니다.
- **포크 없는 마이크로초 미만 리셋 (Forkless Sub-Microsecond Reset)**: `ctz`(후행 0 카운트) 비트 순회를 통해 변경된 페이지만 선별 복사하고, 클린 메모리는 건너뜁니다.
- **결정론적 변이 생성기 (Deterministic Mutator)**: 시드 기반 의사 난수 비트 및 바이트 변이기로 비트 플립, 산술 연산, 바이트 치환을 생성합니다.

## 성능

최신 표준 x86_64 및 AArch64 하드웨어 기준:
- **처리량**: 마이크로 벤치마크 기준 초당 2,000,000회 이상 실행.
- **리셋 지연시간**: 롤백당 약 0.46마이크로초.

## 빌드 및 사용법

```bash
# 단위 테스트 실행
zig build test

# 최적화된 바이너리 빌드
zig build -Doptimize=ReleaseFast

# 100,000회 스냅샷 퍼징 실행
./zig-out/bin/kyanite fuzz 100000
```

## 0.3.0 변경 사항

- `auth_state` 데모 타깃: 일부러 버그 세 가지를 심은 장난감 로그인 절차로, 상태가 있는 입력에 퍼저를 시험합니다. 실제 로그인 서비스를 검사하지는 않습니다.

## 0.2.0 변경 사항

- **커버리지 기반 퍼징**: 64 KiB 엣지 카운터 맵과 AFL 히트 카운트 버킷으로 새 엣지와 새 버킷을 찾은 입력을 코퍼스에 추가합니다.
- **코퍼스 스케줄러**: 엣지별 최소 입력을 우선시하고, 모든 엣지를 덮는 favoured 집합을 우선 변이합니다.
- **havoc 변이기**: 비트/바이트 플립, 8/16/32비트 산술, interesting 값, 블록 삭제/복제/삽입/덮어쓰기, 스플라이스, 사전 토큰 등 17가지 결정론적 연산자를 제공합니다 (`--dict`, `--auto-dict`).
- **크래시 중복 제거와 최소화**: 종류와 크래시 지점으로 중복을 제거하고, `--minimize`는 ddmin, 블록 제거, 바이트 정규화로 1-최소 재현 입력을 만듭니다.
- **감사 롤백**: `writeTracked`는 범위를 벗어나거나 오버플로하는 쓰기를 거부하고, `--audit`은 추적되지 않은 쓰기로 바뀐 페이지까지 복원합니다.
- **디스크 저장**: `--corpus DIR`, `--crashes DIR`로 코퍼스와 재현 입력을 저장하고 불러옵니다.
- **CLI**: `run`, `bench`, `replay`, `minimize`, `targets`, `--version` 명령과 `--json` 출력을 추가했습니다. 기존 `fuzz` 명령은 그대로입니다.

```bash
./zig-out/bin/kyanite run --target tlv --iters 200000 --auto-dict --corpus corpus --crashes crashes --minimize
./zig-out/bin/kyanite bench --iters 200000 --json
```

## 라이선스

MIT License. Copyright (c) 2026 Jeong Hoon Kim.
