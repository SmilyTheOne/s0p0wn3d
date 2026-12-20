/*
 * privesc.c -- Privilege Escalation Scanner
 *
 * Checks for common Windows misconfigurations:
 *   1. Unquoted service paths with spaces
 *   2. Writable service binary directories
 *   3. AlwaysInstallElevated registry keys
 *   4. Current token privileges (SeDebug, SeImpersonate, etc.)
 *   5. Writable PATH directories
 *
 * All checks use only Win32 APIs — no external tools.
 *
 * ATT&CK: T1574.009, T1574.010, T1548.002
 */

#include "privesc.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>

static int buf_append(char *out, size_t out_size, size_t *pos, const char *fmt, ...)
{
    if (*pos >= out_size - 1) return -1;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(out + *pos, out_size - *pos, fmt, ap);
    va_end(ap);
    if (n > 0) *pos += (size_t)n;
    return n;
}

/* -- Check 1: Unquoted service paths -------------------------------- */

static int check_unquoted_services(char *out, size_t out_size, size_t *pos)
{
    int findings = 0;

    SC_HANDLE scm = OpenSCManager(NULL, NULL, SC_MANAGER_ENUMERATE_SERVICE);
    if (!scm) return 0;

    DWORD needed = 0, count = 0, resume = 0;
    EnumServicesStatusExA(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32,
                          SERVICE_STATE_ALL, NULL, 0,
                          &needed, &count, &resume, NULL);

    BYTE *buf = (BYTE *)malloc(needed);
    if (!buf) { CloseServiceHandle(scm); return 0; }

    if (!EnumServicesStatusExA(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32,
                               SERVICE_STATE_ALL, buf, needed,
                               &needed, &count, &resume, NULL)) {
        free(buf);
        CloseServiceHandle(scm);
        return 0;
    }

    ENUM_SERVICE_STATUS_PROCESSA *svcs = (ENUM_SERVICE_STATUS_PROCESSA *)buf;

    for (DWORD i = 0; i < count; i++) {
        SC_HANDLE svc = OpenServiceA(scm, svcs[i].lpServiceName,
                                     SERVICE_QUERY_CONFIG);
        if (!svc) continue;

        DWORD cfg_needed = 0;
        QueryServiceConfigA(svc, NULL, 0, &cfg_needed);
        QUERY_SERVICE_CONFIGA *cfg = (QUERY_SERVICE_CONFIGA *)malloc(cfg_needed);
        if (!cfg) { CloseServiceHandle(svc); continue; }

        if (QueryServiceConfigA(svc, cfg, cfg_needed, &cfg_needed)) {
            char *path = cfg->lpBinaryPathName;
            if (path && path[0] != '"' && strchr(path, ' ') != NULL) {
                char *sys = strstr(path, "\\system32\\");
                char *sys2 = strstr(path, "\\SysWOW64\\");
                if (!sys && !sys2) {
                    buf_append(out, out_size, pos,
                        "  [!] UNQUOTED SERVICE PATH: %s\n"
                        "      Service: %s\n"
                        "      -> An attacker can place an exe in a parent folder\n",
                        path, svcs[i].lpServiceName);
                    findings++;
                }
            }
        }
        free(cfg);
        CloseServiceHandle(svc);
    }

    free(buf);
    CloseServiceHandle(scm);
    return findings;
}

/* -- Check 2: AlwaysInstallElevated --------------------------------- */

static int check_always_install_elevated(char *out, size_t out_size, size_t *pos)
{
    int findings = 0;
    HKEY hKey;
    DWORD val = 0, val_size = sizeof(val);

    if (RegOpenKeyExA(HKEY_CURRENT_USER,
            "SOFTWARE\\Policies\\Microsoft\\Windows\\Installer",
            0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        if (RegQueryValueExA(hKey, "AlwaysInstallElevated", NULL, NULL,
                             (BYTE *)&val, &val_size) == ERROR_SUCCESS && val == 1) {
            buf_append(out, out_size, pos,
                "  [!] AlwaysInstallElevated = 1 (HKCU)\n"
                "      -> Any user can install MSI as SYSTEM\n");
            findings++;
        }
        RegCloseKey(hKey);
    }

    val = 0; val_size = sizeof(val);
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
            "SOFTWARE\\Policies\\Microsoft\\Windows\\Installer",
            0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        if (RegQueryValueExA(hKey, "AlwaysInstallElevated", NULL, NULL,
                             (BYTE *)&val, &val_size) == ERROR_SUCCESS && val == 1) {
            buf_append(out, out_size, pos,
                "  [!] AlwaysInstallElevated = 1 (HKLM)\n"
                "      -> Confirms MSI install as SYSTEM is possible\n");
            findings++;
        }
        RegCloseKey(hKey);
    }

    return findings;
}

/* -- Check 3: Token privileges -------------------------------------- */

static int check_token_privileges(char *out, size_t out_size, size_t *pos)
{
    int findings = 0;
    HANDLE hToken;

    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken))
        return 0;

    DWORD needed = 0;
    GetTokenInformation(hToken, TokenPrivileges, NULL, 0, &needed);
    TOKEN_PRIVILEGES *tp = (TOKEN_PRIVILEGES *)malloc(needed);
    if (!tp) { CloseHandle(hToken); return 0; }

    if (!GetTokenInformation(hToken, TokenPrivileges, tp, needed, &needed)) {
        free(tp);
        CloseHandle(hToken);
        return 0;
    }

    static const char *interesting[] = {
        "SeDebugPrivilege",
        "SeImpersonatePrivilege",
        "SeAssignPrimaryTokenPrivilege",
        "SeTakeOwnershipPrivilege",
        "SeLoadDriverPrivilege",
        "SeBackupPrivilege",
        "SeRestorePrivilege",
        NULL
    };

    for (DWORD i = 0; i < tp->PrivilegeCount; i++) {
        char name[256];
        DWORD name_len = sizeof(name);
        if (!LookupPrivilegeNameA(NULL, &tp->Privileges[i].Luid, name, &name_len))
            continue;

        for (int j = 0; interesting[j]; j++) {
            if (strcmp(name, interesting[j]) == 0) {
                const char *state = (tp->Privileges[i].Attributes & SE_PRIVILEGE_ENABLED)
                                    ? "ENABLED" : "DISABLED";
                buf_append(out, out_size, pos,
                    "  [*] %s (%s)\n", name, state);
                findings++;
                break;
            }
        }
    }

    free(tp);
    CloseHandle(hToken);
    return findings;
}

/* -- Check 4: Writable PATH directories ----------------------------- */

static int check_writable_path_dirs(char *out, size_t out_size, size_t *pos)
{
    int findings = 0;
    char *path_env = getenv("PATH");
    if (!path_env) return 0;

    char *path_copy = _strdup(path_env);
    if (!path_copy) return 0;

    char *ctx = NULL;
    char *dir = strtok_s(path_copy, ";", &ctx);

    while (dir) {
        if (dir[0] == '\0') { dir = strtok_s(NULL, ";", &ctx); continue; }

        char test_path[MAX_PATH];
        snprintf(test_path, sizeof(test_path), "%s\\privesc_write_test.tmp", dir);

        HANDLE hFile = CreateFileA(test_path, GENERIC_WRITE, 0, NULL,
                                   CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hFile != INVALID_HANDLE_VALUE) {
            CloseHandle(hFile);
            DeleteFileA(test_path);

            char sys32[] = "C:\\Windows\\system32";
            char win[] = "C:\\Windows";
            if (_stricmp(dir, sys32) != 0 && _stricmp(dir, win) != 0) {
                buf_append(out, out_size, pos,
                    "  [!] WRITABLE PATH DIR: %s\n"
                    "      -> DLL hijacking / binary planting possible\n", dir);
                findings++;
            }
        }
        dir = strtok_s(NULL, ";", &ctx);
    }

    free(path_copy);
    return findings;
}

/* -- Check 5: UAC level --------------------------------------------- */

static int check_uac_level(char *out, size_t out_size, size_t *pos)
{
    int findings = 0;
    HKEY hKey;

    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
            0, KEY_READ, &hKey) == ERROR_SUCCESS) {

        DWORD consent = 0xFFFF, prompt = 0xFFFF;
        DWORD sz = sizeof(DWORD);

        RegQueryValueExA(hKey, "ConsentPromptBehaviorAdmin", NULL, NULL,
                         (BYTE *)&consent, &sz);
        sz = sizeof(DWORD);
        RegQueryValueExA(hKey, "EnableLUA", NULL, NULL,
                         (BYTE *)&prompt, &sz);

        if (prompt == 0) {
            buf_append(out, out_size, pos,
                "  [!] UAC is DISABLED (EnableLUA=0)\n"
                "      -> No elevation prompt, admin token always available\n");
            findings++;
        } else if (consent == 0) {
            buf_append(out, out_size, pos,
                "  [!] UAC: admin auto-elevates without prompt (ConsentPromptBehaviorAdmin=0)\n");
            findings++;
        }

        RegCloseKey(hKey);
    }

    return findings;
}

/* -- Public API ----------------------------------------------------- */

int privesc_scan(char *out, size_t out_size)
{
    size_t pos = 0;
    int total = 0;

    buf_append(out, out_size, &pos, "[privesc] Scanning for privilege escalation vectors...\n\n");

    buf_append(out, out_size, &pos, "--- Token Privileges ---\n");
    int t = check_token_privileges(out, out_size, &pos);
    total += t;
    if (t == 0) buf_append(out, out_size, &pos, "  (none interesting)\n");

    buf_append(out, out_size, &pos, "\n--- Unquoted Service Paths ---\n");
    t = check_unquoted_services(out, out_size, &pos);
    total += t;
    if (t == 0) buf_append(out, out_size, &pos, "  (none found)\n");

    buf_append(out, out_size, &pos, "\n--- AlwaysInstallElevated ---\n");
    t = check_always_install_elevated(out, out_size, &pos);
    total += t;
    if (t == 0) buf_append(out, out_size, &pos, "  (not set)\n");

    buf_append(out, out_size, &pos, "\n--- UAC Configuration ---\n");
    t = check_uac_level(out, out_size, &pos);
    total += t;
    if (t == 0) buf_append(out, out_size, &pos, "  (default - prompt enabled)\n");

    buf_append(out, out_size, &pos, "\n--- Writable PATH Directories ---\n");
    t = check_writable_path_dirs(out, out_size, &pos);
    total += t;
    if (t == 0) buf_append(out, out_size, &pos, "  (none writable)\n");

    buf_append(out, out_size, &pos, "\n[privesc] Scan complete: %d finding(s)\n", total);
    return total;
}
