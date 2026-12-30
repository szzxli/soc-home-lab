# Fuzzing & Reverse Engineering Case Study: `tlv_log_parser`

A reproducible end-to-end vulnerability research, headless reverse-engineering, patching, and detection-engineering case study built in `labs/fuzzing-re/`.

## Scope and target

We wrote a small (~195-line) C binary TLV log-record parser (`src/tlv_parser_vuln.c`) that parses `TLOG` v1 packets containing four record types: `HOSTNAME (0x01)`, `MESSAGE (0x02)`, `TAG_ARRAY (0x03)`, and `METADATA_KV (0x04)`. Three classic memory-safety bugs were deliberately planted:

| Bug | Function | CWE | Root cause |
|---|---|---|---|
| 1 | `parse_hostname()` | CWE-122 (Heap-based Buffer Overflow) | Allocates a fixed `malloc(64)` buffer but permits `len <= 255` before `memcpy(host, payload, len)`. |
| 2 | `parse_metadata_kv()` | CWE-125 (Out-of-bounds Read) | Reads embedded `key_len` (1 B) and `val_len` (2 B) without verifying `3 + key_len + val_len <= len`. |
| 3 | `parse_tag_array()` | CWE-190 (Integer Overflow -> Heap Overflow) | Computes `uint16_t alloc_bytes = (uint16_t)(count * 32)`, which wraps modulo 65536 when `count >= 2048`, allocates `malloc(alloc_bytes + 16)`, and writes `count` 32-byte structs. |

## Toolchain versions (all free / open-source)

- Compiler & sanitizers: `Debian clang version 19.1.7 (3+b1)` (`-fsanitize=fuzzer,address,undefined`)
- Coverage: `llvm-profdata` / `llvm-cov` (Debian LLVM 19.1.7)
- Reverse engineering: `Ghidra 12.2 PUBLIC (2026-10-16)` headless (`analyzeHeadless`) on `OpenJDK 25.0.5.1`
- Host OS: Debian GNU/Linux 13 (trixie), x86_64

## 1. Fuzzing campaign and crash triage

Starting from 5 valid seed files (`corpus/seed_*.tlog`), we ran `libFuzzer` with ASan and UBSan enabled:

| Metric | Vulnerable binary | Patched binary |
|---|---:|---:|
| Seed | 42 | 42 |
| Time to first crash | **105 ms** (`parse_metadata_kv`, CWE-125) | None |
| 30s campaign executions | 313,472 (`-fork=1 -ignore_crashes=1`) | **11,442,375** (31s wall) |
| Total crash files | 264 | **0** |
| Unique bugs found | **3 / 3** | **0** |

Crash distribution across the 264 crash inputs: `parse_tag_array` (227), `parse_metadata_kv` (30), `parse_hostname` (7).

### Minimized reproducers and minimizer bug-switching lesson

| Bug | Reproducer file | Raw -> Final size | ASan error | Patched CLI telemetry |
|---|---|---:|---|---|
| CWE-122 | `reproducers/repro_cwe122_hostname_heap_overflow.tlog` | 78 B -> 75 B | `heap-buffer-overflow` in `__asan_memcpy` via `parse_hostname` | `status_code: -5`, `reason: "hostname_overflow_attempt"` |
| CWE-125 | `reproducers/repro_cwe125_kv_oob_read.tlog` | 20 B -> 20 B | `heap-buffer-overflow` READ at `tlv_parser_vuln.c:118` in `parse_metadata_kv` | `status_code: -6`, `reason: "kv_oob_length"` |
| CWE-190 | `reproducers/repro_cwe190_tag_int_overflow.tlog` | 56 B -> 12 B | `heap-buffer-overflow` in `__asan_memset` via `parse_tag_array` | `status_code: -7`, `reason: "tag_count_overflow"` |

**Practical triage note:** When running `-minimize_crash=1` on a `parse_metadata_kv` crash, libFuzzer mutated the record type byte from `0x04` to `0x03` because a 12-byte `parse_tag_array` crash was shorter than the 20-byte `parse_metadata_kv` crash ("bug-switching"). We verified each minimized reproducer's crashing stack frame against its target function and retained the shortest raw 20-byte crash that specifically triggered `parse_metadata_kv`.

### Code coverage (`llvm-cov`)

| Corpus | Functions | Lines | Regions | Branches |
|---|---:|---:|---:|---:|
| 5 seeds + 3 reproducers | 100.00% (7/7) | 68.72% (123/179) | 68.75% (99/144) | 69.70% (46/66) |
| Post-30s evolved corpus | **100.00% (7/7)** | **92.18% (165/179)** | **91.67% (132/144)** | **90.91% (60/66)** |

The remaining 14 uncovered lines are `malloc`/`calloc` OOM failure paths and the defensive null-pointer guard on `tlv_parse_buffer()`.

## 2. Headless reverse engineering (Ghidra 12.2 on stripped `-O2` binary)

We compiled `src/tlv_parser_vuln.c` + `src/tlv_parse_cli.c` with `clang -O2 -s -fno-pie -no-pie` (`file` confirms `stripped`; `nm` reports `no symbols`), then ran Ghidra headless (`re/DecompileTarget.java`). Analysis completed in **2 seconds** and decompiled **7 functions** (`re/ghidra_decompiled.c`).

From the stripped binary alone, we located the dispatcher and all three bugs:

1. **Dispatcher (`FUN_004011e0`):** Checks little-endian magic `*param_1 == 0x474f4c54` (`"TLOG"`), version `1`, big-endian record count, and switches on record type `1..4` into `FUN_00401350`, `FUN_004013f0`, `FUN_00401470`, and `FUN_00401590`.
2. **CWE-122 in `FUN_00401350` (`parse_hostname`):**
   ```c
   if ((ushort)(param_2 - 0x100) < 0xff01) { ... } // rejects only 0 or > 255
   __dest = malloc(0x40);                           // fixed 64-byte heap buffer
   memcpy(__dest, param_1, (ulong)param_2);         // copies up to 255 bytes
   ```
3. **CWE-190 in `FUN_00401470` (`parse_tag_array`):** Compiler `-O2` optimization makes the 16-bit wraparound visually unmistakable in Ghidra's decompiler output:
   ```c
   uVar4 = *param_1 << 8 | *param_1 >> 8;
   pvVar2 = malloc((ulong)((uVar4 & 0x7ff) << 5 | 0x10)); // masked to 11 bits!
   ...
   do { ... lVar6 = lVar6 + 0x20; } while ((ulong)uVar4 << 5 != lVar6); // unmasked loop!
   ```
   Because `count * 32` was truncated to `uint16_t`, `clang -O2` emitted `(uVar4 & 0x7ff) << 5` for the allocation size while still iterating `uVar4` times. Passing `uVar4 = 0x0800` (2048) allocates `0x10` (16) bytes and writes `65,536` bytes.
4. **CWE-125 in `FUN_00401590` (`parse_metadata_kv`):** Checks `param_2 < 3`, extracts `key_len` and `val_len`, and loops over `param_1 + 3` and `param_1 + 3 + key_len` without comparing `3 + key_len + val_len` to `param_2`.

## 3. Patch, regression tests, and detection rule

- **Patch (`src/tlv_parser.c`):** Enforced `len <= TLV_MAX_HOSTNAME (63)` with `malloc(len + 1)`, checked `(size_t)3 + key_len + val_len <= len`, and capped `count <= TLV_MAX_TAGS (64)` using `calloc(count, sizeof(tlv_tag_entry_t))`.
- **Re-fuzzing:** 11,442,375 executions over 30s with ASan+UBSan produced **0 crashes**.
- **Detection engineering (`detections/tlv_parser_exploit_attempt.yml`):** A Sigma rule matching structured `parser_error` rejection telemetry (`hostname_overflow_attempt`, `kv_oob_length`, `tag_count_overflow`) and unpatched `process_crash` signals (`SIGSEGV`, `SIGABRT`, `SIGBUS`). Verified in `tests/test_fuzzing_re.py` with 4/4 true positives and 0 false positives across all 5 benign seeds and benign parse errors (`bad_magic`).

## Limitations

- **Planted bugs on a small target:** The parser is ~195 lines with three deliberately planted CWEs rather than an unknown vulnerability in a large third-party codebase. The goal is demonstrating a clean, reproducible fuzzing -> RE -> patch -> regression -> detection workflow.
- **Short fuzzing budget:** 30s local / 60s CI smoke runs are sufficient for a small stateless parser, whereas stateful network daemons require dictionary-guided/structure-aware fuzzing, persistent corpora, and multi-hour or continuous OSS-Fuzz runs.
- **No exploit weaponization:** We stop at crash triage, root-cause identification, patching, and defensive telemetry; we do not develop heap exploitation primitives.
