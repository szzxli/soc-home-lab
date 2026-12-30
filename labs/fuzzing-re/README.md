# Fuzzing & Reverse Engineering Lab (`labs/fuzzing-re`)

End-to-end vulnerability research and defensive engineering loop on a small, realistic C binary TLV log-record parser (`tlv_log_parser`, ~195 lines):

1. **Coverage-guided fuzzing** with `clang` + `libFuzzer` + `ASan`/`UBSan` to discover three deliberately planted memory-safety bugs (CWE-122 heap overflow, CWE-125 out-of-bounds read, CWE-190 integer overflow -> undersized allocation).
2. **Headless reverse engineering** of a stripped `-O2` ELF binary (`nm: no symbols`) using **Ghidra 12.2 PUBLIC** (`analyzeHeadless` + `DecompileTarget.java`) to locate the vulnerable functions and root causes from the binary alone.
3. **Patching, re-fuzzing, and coverage measurement** (`llvm-cov`) showing 0 crashes across 11.4M executions on the patched parser and 92.18% line coverage.
4. **Regression & detection engineering**: minimized crash reproducers verified under ASan/UBSan + a Sigma detection rule (`detections/tlv_parser_exploit_attempt.yml`) tested for 100% recall on exploit-attempt telemetry and 0 false positives on benign traffic.

## Quick start

```bash
cd labs/fuzzing-re
make all          # generate seeds + build vuln, fixed, and stripped binaries
make test         # run regression + Sigma detection pytest suite
make fuzz-fixed FUZZ_TIME=30   # 30s smoke fuzz on patched binary
make coverage     # llvm-cov report on patched parser
make re-ghidra    # headless Ghidra decompilation of stripped -O2 binary
```

Full writeup with methodology, real numbers, Ghidra pseudocode, and honest limitations: [`docs/reports/fuzzing-re-case-study.md`](../../docs/reports/fuzzing-re-case-study.md).
