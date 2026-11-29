/*
 * shell.h — Persistent Shell (M1)
 *
 * Spawns cmd.exe /k with pipes for a stateful shell session.
 *
 * ATT&CK: T1059.003 (Windows Command Shell)
 */

#ifndef S0P0WN3D_SHELL_H
#define S0P0WN3D_SHELL_H

#include <windows.h>

typedef struct {
    HANDLE hProcess;
    HANDLE hThread;
    HANDLE hStdinWrite;
    HANDLE hStdoutRead;
    int    active;
} shell_session_t;

int  shell_start(shell_session_t *sess);
int  shell_exec(shell_session_t *sess, const char *cmd,
                char *output, size_t output_size);
void shell_stop(shell_session_t *sess);

#endif /* S0P0WN3D_SHELL_H */
