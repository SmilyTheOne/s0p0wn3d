/*
 * shell.h — Persistent shell session (M1)
 *
 * Maintains a long-lived cmd.exe process with stdin/stdout pipes.
 * Commands are written to stdin and output is read from stdout.
 *
 * ATT&CK: T1059.003 (Windows Command Shell)
 */

#ifndef S0P0WN3D_SHELL_H
#define S0P0WN3D_SHELL_H

#include <windows.h>
#include <stddef.h>

typedef struct {
    HANDLE hProcess;
    HANDLE hThread;
    HANDLE hStdinWrite;
    HANDLE hStdoutRead;
    int    active;
} shell_session_t;

/*
 * Start a persistent cmd.exe /k session.
 * Returns 0 on success, -1 on failure.
 */
int shell_start(shell_session_t *sess);

/*
 * Execute a command in the persistent shell.
 * Writes cmd + \r\n to stdin, reads output until timeout.
 * Returns 0 on success, -1 on failure.
 */
int shell_exec(shell_session_t *sess, const char *cmd,
               char *output, size_t output_size);

/*
 * Terminate the shell process and close all handles.
 */
void shell_stop(shell_session_t *sess);

#endif /* S0P0WN3D_SHELL_H */