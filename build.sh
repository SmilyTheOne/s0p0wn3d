#!/bin/bash
# Build script for s0p0wn3d
# Usage: bash build.sh [agent|controller|watchdog|all|static]
#
#   all    — dynamic build (needs MSYS2 MINGW64 to run)
#   static — static build (standalone .exe, runs from cmd.exe)

TARGET=${1:-all}
STATIC_FLAGS=""

if [ "$TARGET" = "static" ]; then
    STATIC_FLAGS="-static"
    echo "[*] Static build — standalone executables"
fi

build_controller() {
    echo "[*] Building controller..."
    gcc -Wall -Wextra -std=c11 -I. -O2 $STATIC_FLAGS \
        -o controller/s0p0wn3d_controller.exe \
        controller/main.c \
        controller/session.c \
        shared/http.c \
        shared/crypto.c \
        shared/cJSON.c \
        -lssl -lcrypto -lws2_32 -lcrypt32 -lgdi32 -ladvapi32 -lws2_32 -lbcrypt
    echo "[+] Controller built: controller/s0p0wn3d_controller.exe"
}

build_agent() {
    echo "[*] Building agent..."
    gcc -Wall -Wextra -std=c11 -I. -O2 $STATIC_FLAGS \
        -o agent/s0p0wn3d_agent.exe \
        agent/main.c \
        agent/shell.c \
        agent/memdump.c \
        agent/persist.c \
        agent/stealth.c \
        agent/rdp.c \
        agent/loot.c \
        agent/keylog.c \
        agent/privesc.c \
        shared/http.c \
        shared/crypto.c \
        shared/cJSON.c \
        -lssl -lcrypto -lws2_32 -lcrypt32 -lgdi32 -lwinmm -lole32 -ladvapi32 -lws2_32 -lbcrypt
    echo "[+] Agent built: agent/s0p0wn3d_agent.exe"
}

build_watchdog() {
    echo "[*] Building watchdog..."
    gcc -Wall -Wextra -std=c11 -I. -O2 $STATIC_FLAGS \
        -o agent/s0p0wn3d_watchdog.exe \
        agent/watchdog.c \
        -ladvapi32
    echo "[+] Watchdog built: agent/s0p0wn3d_watchdog.exe"
}

case "$TARGET" in
    agent)      build_agent ;;
    controller) build_controller ;;
    watchdog)   build_watchdog ;;
    all|static) build_controller; build_agent; build_watchdog ;;
    *)          echo "Usage: bash build.sh [agent|controller|watchdog|all|static]" ;;
esac
