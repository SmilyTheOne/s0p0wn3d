/*
 * session.h — Session management for s0P0wn3d controller (M1)
 *
 * Tracks connected agents by their session UUID.
 * Maintains per-session state (last command, last seen, seq counter).
 */

#ifndef S0P0WN3D_SESSION_H
#define S0P0WN3D_SESSION_H

#include <time.h>
#include "../shared/protocol.h"

#define MAX_SESSIONS 32

typedef struct {
    char     id[MAX_SESSION_ID];
    char     last_cmd[MAX_CMD_LEN];
    char     last_output[MAX_OUTPUT_LEN];
    int      last_seq;
    time_t   last_seen;
    int      active;
} session_t;

/* Initialize the session table. */
void session_init(void);

/*
 * Get or create a session by ID.
 * Returns pointer to the session, or NULL if table is full.
 */
session_t *session_get_or_create(const char *id);

/* Update last_seen timestamp. */
void session_touch(const char *id);

/* Record a command execution. */
void session_record(const char *id, const char *cmd, const char *output, int seq);

/* Print all active sessions. */
void session_list(void);

/* Get the next sequence number for a session. */
int session_next_seq(const char *id);

/* Return the first active session, or NULL. */
session_t *session_first_active(void);

#endif /* S0P0WN3D_SESSION_H */