/*
 * protocol.h — s0P0wn3d C2 Protocol (M0)
 *
 * Defines the wire format between controller and agent.
 * Transport: HTTP (GET /ping, POST /result)
 * Encoding:  JSON
 *
 * ATT&CK: T1071.001 (Web Protocols)
 */

#ifndef S0P0WN3D_PROTOCOL_H
#define S0P0WN3D_PROTOCOL_H

/* ── Constants ─────────────────────────────────────────────────────── */

#define C2_HOST         "127.0.0.1"
#define C2_PORT         8080
#define POLL_INTERVAL   5       /* seconds between beacons */
#define MAX_CMD_LEN     1024
#define MAX_OUTPUT_LEN  8192
#define MAX_HEADER_LEN  2048

/* HTTP endpoints */
#define EP_PING         "/ping"
#define EP_RESULT       "/result"

/* ── Message format ──────────────────────────────────────────────────
 *
 * Controller → Agent (GET /ping response):
 *   { "cmd": "<shell command>", "session": "<uuid>" }
 *
 * Agent → Controller (POST /result body):
 *   { "output": "<stdout>", "session": "<uuid>" }
 *
 * For M0 the session field is a fixed string.
 * In M2 it will be derived from the RSA/AES handshake.
 * ──────────────────────────────────────────────────────────────────── */

#define SESSION_ID      "s0p0wn3d-m0"

#endif /* S0P0WN3D_PROTOCOL_H */