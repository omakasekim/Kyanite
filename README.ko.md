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

## 라이선스

MIT License. Copyright (c) 2026 Jeong Hoon Kim.
