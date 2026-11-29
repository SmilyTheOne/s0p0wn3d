/*
 * loot.h — File Discovery (M5)
 *
 * Recursively scan directories for high-value files
 * (documents, credentials, keys, configs).
 *
 * ATT&CK: T1083 (File and Directory Discovery)
 *         T1005 (Data from Local System)
 */

#ifndef S0P0WN3D_LOOT_H
#define S0P0WN3D_LOOT_H

#include <stddef.h>

/*
 * Scan a directory recursively for interesting files.
 * path: root directory to scan (e.g. "C:\\Users")
 * output: buffer to receive the file listing
 * output_size: size of the output buffer
 * max_depth: maximum recursion depth (0 = unlimited)
 *
 * Returns the number of files found, or -1 on error.
 */
int loot_scan(const char *path, char *output, size_t output_size, int max_depth);

#endif /* S0P0WN3D_LOOT_H */
