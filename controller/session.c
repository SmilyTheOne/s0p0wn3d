/*
 * session.c — Session management implementation (M1)
 */

#include "session.h"
#include <stdio.h>
#include <string.h>

static session_t sessions[MAX_SESSIONS];
static int       session_count = 0;

void session_init(void)
{
    memset(sessions, 0, sizeof(sessions));
    session_count = 0;
}

session_t *session_get_or_create(const char *id)
{
    /* Search for existing session */
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (sessions[i].active && strcmp(sessions[i].id, id) == 0)
            return &sessions[i];
    }

    /* Create new session */
    if (session_count >= MAX_SESSIONS)
        return NULL;

    session_t *s = &sessions[session_count];
    memset(s, 0, sizeof(*s));
    strncpy(s->id, id, MAX_SESSION_ID - 1);
    s->id[MAX_SESSION_ID - 1] = '\0';
    s->active = 1;
    s->last_seen = time(NULL);
    session_count++;

    printf("[session] new agent registered: %s\n", id);
    return s;
}

void session_touch(const char *id)
{
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (sessions[i].active && strcmp(sessions[i].id, id) == 0) {
            sessions[i].last_seen = time(NULL);
            return;
        }
    }
}

void session_record(const char *id, const char *cmd, const char *output, int seq)
{
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (sessions[i].active && strcmp(sessions[i].id, id) == 0) {
            strncpy(sessions[i].last_cmd, cmd, MAX_CMD_LEN - 1);
            strncpy(sessions[i].last_output, output, MAX_OUTPUT_LEN - 1);
            sessions[i].last_seq = seq;
            sessions[i].last_seen = time(NULL);
            return;
        }
    }
}

void session_list(void)
{
    printf("\n┌─────────────────────────────────────────────────────────────────────────┐\n");
    printf("│ %-12s │ %-6s │ %-20s │ %-20s │\n",
           "SESSION", "SEQ", "LAST_CMD", "LAST_SEEN");
    printf("├─────────────────────────────────────────────────────────────────────────┤\n");

    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (!sessions[i].active) continue;

        char time_str[64];
        struct tm *tm_info = localtime(&sessions[i].last_seen);
        strftime(time_str, sizeof(time_str), "%H:%M:%S", tm_info);

        printf("│ %-12s │ %-6d │ %-20.20s │ %-20s │\n",
               sessions[i].id,
               sessions[i].last_seq,
               sessions[i].last_cmd,
               time_str);
    }

    printf("└─────────────────────────────────────────────────────────────────────────┘\n");
    printf("  %d active session(s)\n\n", session_count);
}

int session_next_seq(const char *id)
{
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (sessions[i].active && strcmp(sessions[i].id, id) == 0)
            return sessions[i].last_seq + 1;
    }
    return 1;
}

session_t *session_first_active(void)
{
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (sessions[i].active)
            return &sessions[i];
    }
    return NULL;
}