/*
 * rdp.h — Remote Desktop Control (M5)
 *
 * Enable/disable RDP via registry + firewall rule.
 *
 * ATT&CK: T1021.001 (Remote Services: Remote Desktop Protocol)
 */

#ifndef S0P0WN3D_RDP_H
#define S0P0WN3D_RDP_H

/*
 * Enable RDP: set fDenyTSConnections=0 + open port 3389.
 * Returns 0 on success, -1 on failure.
 */
int rdp_enable(void);

/*
 * Disable RDP: set fDenyTSConnections=1 + close port 3389.
 * Returns 0 on success, -1 on failure.
 */
int rdp_disable(void);

/*
 * Check RDP status.
 * Returns 1 if enabled, 0 if disabled, -1 on error.
 */
int rdp_status(void);

#endif /* S0P0WN3D_RDP_H */
