CC = clang
CFLAGS_COMMON = -Wall -Wextra -Isrc
FUZZ_FLAGS = -g -O1 -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer
COV_FLAGS = -g -O1 -fprofile-instr-generate -fcoverage-mapping -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer
STRIPPED_FLAGS = -O2 -s -fno-pie -no-pie
GHIDRA_HEADLESS ?= /workspace/tools-opt/ghidra_12.2_PUBLIC/support/analyzeHeadless
FUZZ_TIME ?= 15

.PHONY: all seeds build-vuln build-fixed build-stripped fuzz-vuln fuzz-fixed coverage re-ghidra test clean

all: seeds build-vuln build-fixed build-stripped

seeds:
	python3 fuzz/make_seeds.py

build-vuln:
	mkdir -p bin
	$(CC) $(CFLAGS_COMMON) $(FUZZ_FLAGS) src/tlv_parser_vuln.c fuzz/fuzz_tlv.c -o bin/fuzz_tlv_vuln
	$(CC) $(CFLAGS_COMMON) -g -O1 -fsanitize=address,undefined src/tlv_parser_vuln.c src/tlv_parse_cli.c -o bin/tlv_cli_vuln_asan

build-fixed:
	mkdir -p bin
	$(CC) $(CFLAGS_COMMON) $(FUZZ_FLAGS) src/tlv_parser.c fuzz/fuzz_tlv.c -o bin/fuzz_tlv_fixed
	$(CC) $(CFLAGS_COMMON) -g -O1 -fsanitize=address,undefined src/tlv_parser.c src/tlv_parse_cli.c -o bin/tlv_cli_fixed_asan

build-stripped:
	mkdir -p bin
	$(CC) $(CFLAGS_COMMON) $(STRIPPED_FLAGS) src/tlv_parser_vuln.c src/tlv_parse_cli.c -o bin/tlv_cli_vuln_stripped

fuzz-fixed: seeds build-fixed
	./bin/fuzz_tlv_fixed -max_total_time=$(FUZZ_TIME) -seed=42 corpus/

coverage: seeds
	mkdir -p bin results
	$(CC) $(CFLAGS_COMMON) $(COV_FLAGS) src/tlv_parser.c fuzz/fuzz_tlv.c -o bin/fuzz_tlv_cov
	LLVM_PROFILE_FILE=results/fuzz_fixed.profraw ./bin/fuzz_tlv_cov -runs=0 corpus/ reproducers/
	llvm-profdata merge -sparse results/fuzz_fixed.profraw -o results/fuzz_fixed.profdata
	llvm-cov report ./bin/fuzz_tlv_cov -instr-profile=results/fuzz_fixed.profdata src/tlv_parser.c > results/coverage_report.txt
	cat results/coverage_report.txt

re-ghidra: build-stripped
	mkdir -p /tmp/ghidra_tlv_proj re
	rm -rf /tmp/ghidra_tlv_proj/*
	JAVA_HOME=/usr/lib/jvm/java-25-openjdk-amd64 $(GHIDRA_HEADLESS) /tmp/ghidra_tlv_proj tlv_proj -import bin/tlv_cli_vuln_stripped -overwrite -scriptPath re -postScript DecompileTarget.java re/ghidra_decompiled.c re/ghidra_functions.json

test: build-fixed
	python3 -m pytest -q tests

clean:
	rm -rf bin results/*.profraw results/*.profdata /tmp/ghidra_tlv_proj
