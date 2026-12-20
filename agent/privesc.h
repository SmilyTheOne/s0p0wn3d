/*
 * privesc.h -- Privilege Escalation Checks
 *
 * Scans for common Windows misconfigurations that allow
 * privilege escalation without any external tool.
 *
 * ATT&CK: T1574.009 (Unquoted Service Paths)
 *         T1574.010 (Services File Permissions Weakness)
 *         T1548.002 (Bypass UAC: AlwaysInstallElevated)
 */

#ifndef S0P0WN3D_PRIVESC_H
#define S0P0WN3D_PRIVESC_H

#include <windows.h>

/*
 * Run all privilege escalation checks.
 * Writes a human-readable report into out.
 * Returns the number of findings.
 */
int privesc_scan(char *out, size_t out_size);

#endif /* S0P0WN3D_PRIVESC_H */
