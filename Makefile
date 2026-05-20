# Archeus top-level build.
#
# Targets:
#   make            -> build BPF objects + Rust workspace (release)
#   make bpf        -> just BPF objects
#   make rust       -> just Rust crates (release)
#   make vmlinux    -> regenerate bpf/vmlinux.h from /sys/kernel/btf/vmlinux
#   make clean      -> drop build artifacts
#
# Requires: clang 17+, bpftool, libbpf headers, cargo, scx submodule.

CLANG          ?= clang
BPFTOOL        ?= bpftool
ARCH           := $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')

BPF_DIR        := bpf
SCHEDS_DIR     := scheds
OUT_DIR        := build
BPF_OUT        := $(OUT_DIR)/bpf
SCX_INCLUDE    := external/scx/scheds/include
SCX_VMLINUX    := external/scx/vmlinux

VMLINUX_H      := $(BPF_DIR)/vmlinux.h

BPF_SRCS       := $(BPF_DIR)/xdp_flow.bpf.c $(BPF_DIR)/detector.bpf.c \
                  $(BPF_DIR)/tc_egress.bpf.c
BPF_OBJS       := $(patsubst $(BPF_DIR)/%.bpf.c,$(BPF_OUT)/%.bpf.o,$(BPF_SRCS))

SCHED_SRCS     := $(SCHEDS_DIR)/scx_archeus.bpf.c
SCHED_OBJS     := $(patsubst $(SCHEDS_DIR)/%.bpf.c,$(BPF_OUT)/%.bpf.o,$(SCHED_SRCS))

BPF_CFLAGS     := -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH) \
                  -Wall -Wno-unused-value -Wno-pointer-sign \
                  -Wno-compare-distinct-pointer-types \
                  -Wno-missing-declarations \
                  -I$(BPF_DIR)

SCHED_CFLAGS   := -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH) \
                  -Wall -Wno-unused-value -Wno-pointer-sign \
                  -Wno-compare-distinct-pointer-types \
                  -Wno-missing-declarations \
                  -I$(BPF_DIR) -I$(SCX_INCLUDE)

.PHONY: all bpf rust vmlinux clean dirs
.DELETE_ON_ERROR:

all: bpf rust

dirs:
	@mkdir -p $(BPF_OUT)

vmlinux: $(VMLINUX_H)

$(VMLINUX_H):
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

bpf: dirs $(VMLINUX_H) $(BPF_OBJS) $(SCHED_OBJS)

$(BPF_OUT)/%.bpf.o: $(BPF_DIR)/%.bpf.c $(VMLINUX_H) $(BPF_DIR)/maps.bpf.h $(BPF_DIR)/archeus.h $(BPF_DIR)/score.bpf.h | dirs
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@
	$(BPFTOOL) gen object $(@:.o=.linked.o) $@ 2>/dev/null || true

$(BPF_OUT)/%.bpf.o: $(SCHEDS_DIR)/%.bpf.c $(VMLINUX_H) $(BPF_DIR)/maps.bpf.h $(BPF_DIR)/archeus.h | dirs
	$(CLANG) $(SCHED_CFLAGS) -c $< -o $@

rust:
	cd userspace && cargo build --release

clean:
	rm -rf $(OUT_DIR)
	cd userspace && cargo clean 2>/dev/null || true
