/*
 * stealth.h — Log Cleaning & Footprint Reduction (M4)
 *
 * Selectively removes specific Event IDs from Windows Event Logs
 * without clearing the entire log.
 *
 * ATT&CK: T1070.004 (Indicator Removal on Host: Clear Windows Event Logs)
 * Resources: Microsoft Docs — Event Log, wevtutil
 */

#ifndef S0P0WN3D_STEALTH_H
#define S0P0WN3D_STEALTH_H

#include <windows.h>

/*
 * Remove all events with a specific Event ID from a given log.
 *
 * log_name: e.g. "Security", "System", "Application"
 * event_id: the Event ID to remove (e.g. 4688)
 *
 * Uses wevtutil cl (clear) with a query filter, or
 * falls back to PowerShell's Clear-EventLog with filtering.
 *
 * Returns 0 on success, -1 on failure.
 *
 * ATT&CK: T1070.004
 */
int stealth_clean_log(const char *log_name, DWORD event_id);

/*
 * Remove the most common detection artifacts:
 *   - Security 4688 (Process Creation)
 *   - Security 4697 (User Logged On)
 *   - System 7045 (Service Installed)
 *
 * Returns the number of logs successfully cleaned.
 */
int stealth_clean_common(void);

#endif /* S0P0WN3D_STEALTH_H */