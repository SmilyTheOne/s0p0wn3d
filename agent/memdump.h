/*
 * memdump.h — Process Memory Dump (M3)
 *
 * ATT&CK: T1003.001 (OS Credential Dumping: LSASS Memory)
 */

#ifndef S0P0WN3D_MEMDUMP_H
#define S0P0WN3D_MEMDUMP_H

#include <windows.h>

DWORD memdump_find_pid(const char *process_name);

int memdump_pid(DWORD pid,
                unsigned char *out_buf, size_t *out_size,
                size_t max_size);

int memdump_process(const char *process_name,
                    unsigned char *out_buf, size_t *out_size,
                    size_t max_size);

#endif /* S0P0WN3D_MEMDUMP_H */
