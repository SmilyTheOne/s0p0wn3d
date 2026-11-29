# s0P0wn3d — Makefile
#
# Targets:
#   make agent       — Build the Windows agent (MinGW cross-compile)
#   make controller  — Build the controller (native)
#   make all         — Build both
#   make clean       — Remove build artifacts
#
# Prerequisites:
#   - MinGW-w64 (for agent): x86_64-w64-mingw32-gcc
#   - GCC or Clang (for controller)
#   - cJSON.c / cJSON.h in shared/

# ── Toolchains ────────────────────────────────────────────────────────

AGENT_CC      = x86_64-w64-mingw32-gcc
CONTROLLER_CC = gcc

# ── Flags ─────────────────────────────────────────────────────────────

CFLAGS_COMMON = -Wall -Wextra -std=c11 -I.
CFLAGS_AGENT  = $(CFLAGS_COMMON) -O2 -static -mwindows
CFLAGS_CTRL   = $(CFLAGS_COMMON) -O2 -lpthread

LDFLAGS_AGENT = -lws2_32 -lwinmm
LDFLAGS_CTRL  = -lpthread

# ── Sources ───────────────────────────────────────────────────────────

SHARED_SRC = shared/http.c shared/cJSON.c

AGENT_SRC  = agent/main.c $(SHARED_SRC)
CTRL_SRC   = controller/main.c $(SHARED_SRC)

# ── Targets ───────────────────────────────────────────────────────────

.PHONY: all agent controller clean

all: agent controller

agent: agent/s0p0wn3d_agent.exe
    @echo "✓ Agent built: agent/s0p0wn3d_agent.exe"

agent/s0p0wn3d_agent.exe: $(AGENT_SRC) shared/protocol.h shared/http.h
    $(AGENT_CC) $(CFLAGS_AGENT) -o $@ $(AGENT_SRC) $(LDFLAGS_AGENT)

controller: controller/s0p0wn3d_controller
    @echo "✓ Controller built: controller/s0p0wn3d_controller"

controller/s0p0wn3d_controller: $(CTRL_SRC) shared/protocol.h shared/http.h
    $(CONTROLLER_CC) $(CFLAGS_CTRL) -o $@ $(CTRL_SRC) $(LDFLAGS_CTRL)

clean:
    rm -f agent/s0p0wn3d_agent.exe controller/s0p0wn3d_controller
    @echo "✓ Cleaned."