#define _WIN32_IE 0x0500
#define WIN32_LEAN_AND_MEAN

#include <winsock2.h>
#include <windows.h>
#include <shellapi.h>
#include <commdlg.h>
#include <iphlpapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>


#define IDC_CMB_ADAPTER   101
#define IDC_BTN_REFRESH   102
#define IDC_TXT_IP        103
#define IDC_TXT_MASK      104
#define IDC_BTN_ADD       105
#define IDC_BTN_REMOVE    106
#define IDC_LST_IPS       107
#define IDC_BTN_LOAD      108
#define IDC_BTN_CLEAR     109
#define IDC_TXT_GW        110
#define IDC_TXT_DNS       111
#define IDC_BTN_STATIC    112
#define IDC_BTN_DHCP      113
#define IDC_TXT_LOG       114
#define IDC_LBL_STATUS    115

typedef struct {
    char name[128];
    char dhcp[32];
    char ips[32][64];
    int ipCount;
    char gw[64];
    char dns[16][64];
    int dnsCount;
} AdapterInfo;

static AdapterInfo g_adapters[64];
static int g_adapterCount = 0;

static HWND g_hCmb, g_hIp, g_hMask, g_hLst, g_hGw, g_hDns, g_hLog, g_hStatus;
static HFONT g_hFont = NULL;

static void TrimStr(char* s) {
    int len = (int)strlen(s);
    while (len > 0 && (s[len - 1] == '\r' || s[len - 1] == '\n' || s[len - 1] == ' ' || s[len - 1] == '\t')) {
        s[--len] = '\0';
    }
    int start = 0;
    while (s[start] == ' ' || s[start] == '\t') start++;
    if (start > 0) memmove(s, s + start, strlen(s + start) + 1);
}

static void AppendLog(const char* msg) {
    SYSTEMTIME st;
    GetLocalTime(&st);
    char line[512];
    sprintf(line, "[%02d:%02d:%02d] %s\r\n", st.wHour, st.wMinute, st.wSecond, msg);

    int len = GetWindowTextLengthA(g_hLog);
    SendMessageA(g_hLog, EM_SETSEL, (WPARAM)len, (LPARAM)len);
    SendMessageA(g_hLog, EM_REPLACESEL, FALSE, (LPARAM)line);
}

static BOOL IsValidIPv4(const char* ip) {
    unsigned int a, b, c, d;
    char extra;
    if (sscanf(ip, "%u.%u.%u.%u%c", &a, &b, &c, &d, &extra) != 4) return FALSE;
    if (a > 255 || b > 255 || c > 255 || d > 255) return FALSE;
    return TRUE;
}

static int MaskToPrefix(const char* mask) {
    unsigned int o[4];
    char extra;
    if (sscanf(mask, "%u.%u.%u.%u%c", &o[0], &o[1], &o[2], &o[3], &extra) != 4) return -1;
    unsigned int val = 0;
    int i;
    for (i = 0; i < 4; i++) {
        if (o[i] > 255) return -1;
        val = (val << 8) | (o[i] & 0xFF);
    }
    /* Sprawdzenie ciaglosci maski */
    unsigned int inv = ~val;
    if ((inv & (inv + 1)) != 0) return -1;

    int prefix = 0;
    unsigned int tmp = val;
    while (tmp & 0x80000000u) {
        prefix++;
        tmp <<= 1;
    }
    return prefix;
}

static BOOL RunHiddenCmd(const char* cmdLine, char* outBuf, DWORD outBufSize, DWORD* exitCode) {
    SECURITY_ATTRIBUTES sa;
    ZeroMemory(&sa, sizeof(sa));
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE hRead = NULL, hWrite = NULL;
    if (outBuf && outBufSize > 0) {
        if (!CreatePipe(&hRead, &hWrite, &sa, 0)) return FALSE;
        SetHandleInformation(hRead, HANDLE_FLAG_INHERIT, 0);
    }

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si));
    ZeroMemory(&pi, sizeof(pi));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW | (hWrite ? STARTF_USESTDHANDLES : 0);
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = hWrite;
    si.hStdError = hWrite;

    char cmdCopy[2048];
    strncpy(cmdCopy, cmdLine, sizeof(cmdCopy) - 1);
    cmdCopy[sizeof(cmdCopy) - 1] = '\0';

    BOOL ok = CreateProcessA(NULL, cmdCopy, NULL, NULL, hWrite ? TRUE : FALSE,
                             CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
    if (hWrite) CloseHandle(hWrite);

    if (!ok) {
        if (hRead) CloseHandle(hRead);
        return FALSE;
    }

    if (outBuf && outBufSize > 0) {
        DWORD total = 0, readNow = 0;
        outBuf[0] = '\0';
        while (total + 1 < outBufSize && ReadFile(hRead, outBuf + total, outBufSize - 1 - total, &readNow, NULL) && readNow > 0) {
            total += readNow;
            outBuf[total] = '\0';
        }
    }
    if (hRead) CloseHandle(hRead);

    WaitForSingleObject(pi.hProcess, 15000);
    if (exitCode) {
        DWORD code = 1;
        GetExitCodeProcess(pi.hProcess, &code);
        *exitCode = code;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return TRUE;
}

typedef BOOL (WINAPI *LPFN_CHECKTOKENMEMBERSHIP)(HANDLE, PSID, PBOOL);

static BOOL IsElevated(void) {
    BOOL isAdmin = FALSE;
    HMODULE hAdv = GetModuleHandleA("advapi32.dll");
    if (!hAdv) hAdv = LoadLibraryA("advapi32.dll");
    if (!hAdv) return FALSE;

    LPFN_CHECKTOKENMEMBERSHIP pCheck =
        (LPFN_CHECKTOKENMEMBERSHIP)GetProcAddress(hAdv, "CheckTokenMembership");
    if (!pCheck) return FALSE;

    SID_IDENTIFIER_AUTHORITY NtAuthority = SECURITY_NT_AUTHORITY;
    PSID AdministratorsGroup = NULL;

    if (AllocateAndInitializeSid(&NtAuthority, 2,
                                 SECURITY_BUILTIN_DOMAIN_RID,
                                 DOMAIN_ALIAS_RID_ADMINS,
                                 0, 0, 0, 0, 0, 0,
                                 &AdministratorsGroup)) {
        BOOL member = FALSE;
        if (pCheck(NULL, AdministratorsGroup, &member) && member) {
            isAdmin = TRUE;
        }
        FreeSid(AdministratorsGroup);
    }
    return isAdmin;
}

static BOOL RelaunchAsAdmin(void) {
    char exePath[MAX_PATH];
    GetModuleFileNameA(NULL, exePath, MAX_PATH);

    SHELLEXECUTEINFOA sei;
    ZeroMemory(&sei, sizeof(sei));
    sei.cbSize = sizeof(sei);
    sei.lpVerb = "runas";
    sei.lpFile = exePath;
    sei.nShow = SW_SHOWNORMAL;

    if (!ShellExecuteExA(&sei)) {
        return FALSE;
    }
    return TRUE;
}

static void ParseNetshConfig(void) {
    g_adapterCount = 0;

    ULONG outBufLen = sizeof(IP_ADAPTER_INFO) * 16;
    PIP_ADAPTER_INFO pAdapterInfo = (IP_ADAPTER_INFO*)malloc(outBufLen);
    if (!pAdapterInfo) return;

    DWORD ret = GetAdaptersInfo(pAdapterInfo, &outBufLen);
    if (ret == ERROR_BUFFER_OVERFLOW) {
        free(pAdapterInfo);
        pAdapterInfo = (IP_ADAPTER_INFO*)malloc(outBufLen);
        if (!pAdapterInfo) return;
        ret = GetAdaptersInfo(pAdapterInfo, &outBufLen);
    }

    if (ret != NO_ERROR) {
        free(pAdapterInfo);
        return;
    }

    PIP_ADAPTER_INFO pCur = pAdapterInfo;
    while (pCur && g_adapterCount < 64) {
        AdapterInfo* cur = &g_adapters[g_adapterCount++];
        ZeroMemory(cur, sizeof(AdapterInfo));

        // W GetAdaptersInfo Description to nazwa karty, a AdapterName to GUID
        strncpy(cur->name, pCur->Description, sizeof(cur->name) - 1);
        strncpy(cur->dhcp, pCur->DhcpEnabled ? "Enabled" : "Disabled", sizeof(cur->dhcp) - 1);

        // Adresy IPv4 
        PIP_ADDR_STRING pIp = &pCur->IpAddressList;
        while (pIp && cur->ipCount < 32) {
            if (pIp->IpAddress.String[0] != '\0' &&
                strcmp(pIp->IpAddress.String, "0.0.0.0") != 0 &&
                strncmp(pIp->IpAddress.String, "169.254.", 8) != 0) {
                strncpy(cur->ips[cur->ipCount++], pIp->IpAddress.String, 63);
            }
            pIp = pIp->Next;
        }

        // Brama domyslna
        if (pCur->GatewayList.IpAddress.String[0] != '\0' &&
            strcmp(pCur->GatewayList.IpAddress.String, "0.0.0.0") != 0) {
            strncpy(cur->gw, pCur->GatewayList.IpAddress.String, sizeof(cur->gw) - 1);
        }

        // Uwaga: GetAdaptersInfo nie zwraca listy DNS (w starym SDK trzeba by GetNetworkParams).
        //  Jesli DNS jest potrzebny, mozna go zostawic pusty lub dopisac GetNetworkParams.
        cur->dnsCount = 0;

        pCur = pCur->Next;
    }

    free(pAdapterInfo);
}

static void RefreshAdaptersUI(void) {
    SendMessageA(g_hCmb, CB_RESETCONTENT, 0, 0);
    ParseNetshConfig();

    int i;
    for (i = 0; i < g_adapterCount; i++) {
        char label[220];
        sprintf(label, "%s [DHCP: %s]", g_adapters[i].name, g_adapters[i].dhcp[0] ? g_adapters[i].dhcp : "?");
        SendMessageA(g_hCmb, CB_ADDSTRING, 0, (LPARAM)label);
    }
    if (g_adapterCount > 0) {
        SendMessageA(g_hCmb, CB_SETCURSEL, 0, 0);
    }
}
/*  to nie dzia³a z Windows 7
static void ParseNetshConfig(void) {
    g_adapterCount = 0;
    char* buf = (char*)malloc(262144);
    if (!buf) return;

    DWORD code = 0;
    if (!RunHiddenCmd("netsh interface ip show config", buf, 262144, &code)) {
        free(buf);
        return;
    }

    // Konwersja OEM (np. CP852/CP437 z netsh) na ANSI dla kontrolek Win32
    OemToCharA(buf, buf);

    AdapterInfo* cur = NULL;
    BOOL inDnsSection = FALSE;

    char* p = buf;
    while (*p) {
        char* nl = strchr(p, '\n');
        if (nl) *nl = '\0';

        char line[512];
        strncpy(line, p, sizeof(line) - 1);
        line[sizeof(line) - 1] = '\0';
        TrimStr(line);

        if (line[0] == '\0') {
            inDnsSection = FALSE;
        } else {
            char* q1 = strchr(line, '"');
            char* q2 = q1 ? strchr(q1 + 1, '"') : NULL;
            if (q1 && q2 && (strstr(line, "interface") || strstr(line, "interfejs") ||
                             strstr(line, "Configuration") || strstr(line, "Konfiguracja"))) {
                if (g_adapterCount < 64) {
                    *q2 = '\0';
                    cur = &g_adapters[g_adapterCount++];
                    ZeroMemory(cur, sizeof(AdapterInfo));
                    strncpy(cur->name, q1 + 1, sizeof(cur->name) - 1);
                    inDnsSection = FALSE;
                }
            } else if (cur) {
                char* colon = strchr(line, ':');
                if (colon) {
                    *colon = '\0';
                    char key[128], val[256];
                    strncpy(key, line, sizeof(key) - 1); key[sizeof(key) - 1] = '\0';
                    strncpy(val, colon + 1, sizeof(val) - 1); val[sizeof(val) - 1] = '\0';
                    TrimStr(key);
                    TrimStr(val);

                    inDnsSection = FALSE;
                    if (strstr(key, "DHCP")) {
                        strncpy(cur->dhcp, val, sizeof(cur->dhcp) - 1);
                    } else if (strstr(key, "IP") || strstr(key, "Adres")) {
                        if (IsValidIPv4(val) && strncmp(val, "169.254.", 8) != 0 && cur->ipCount < 32) {
                            strncpy(cur->ips[cur->ipCount++], val, 63);
                        }
                    } else if (strstr(key, "Gateway") || strstr(key, "Brama")) {
                        if (IsValidIPv4(val)) {
                            strncpy(cur->gw, val, sizeof(cur->gw) - 1);
                        }
                    } else if (strstr(key, "DNS")) {
                        inDnsSection = TRUE;
                        if (IsValidIPv4(val) && cur->dnsCount < 16) {
                            strncpy(cur->dns[cur->dnsCount++], val, 63);
                        }
                    }
                } else if (inDnsSection && IsValidIPv4(line) && cur->dnsCount < 16) {
                    strncpy(cur->dns[cur->dnsCount++], line, 63);
                }
            }
        }

        if (!nl) break;
        p = nl + 1;
    }

    free(buf);
}

static void RefreshAdaptersUI(void) {
    SendMessageA(g_hCmb, CB_RESETCONTENT, 0, 0);
    ParseNetshConfig();

    int i;
    for (i = 0; i < g_adapterCount; i++) {
        char label[220];
        sprintf(label, "%s [DHCP: %s]", g_adapters[i].name, g_adapters[i].dhcp[0] ? g_adapters[i].dhcp : "?");
        SendMessageA(g_hCmb, CB_ADDSTRING, 0, (LPARAM)label);
    }
    if (g_adapterCount > 0) {
        SendMessageA(g_hCmb, CB_SETCURSEL, 0, 0);
    }
}
koniec metod pod windows XP/10/11 */
static void SyncSelectedAdapterToUI(void) {
    int idx = (int)SendMessageA(g_hCmb, CB_GETCURSEL, 0, 0);
    SendMessageA(g_hLst, LB_RESETCONTENT, 0, 0);
    SetWindowTextA(g_hGw, "");
    SetWindowTextA(g_hDns, "");

    if (idx < 0 || idx >= g_adapterCount) return;
    AdapterInfo* a = &g_adapters[idx];

    char maskBuf[64];
    GetWindowTextA(g_hMask, maskBuf, sizeof(maskBuf));
    TrimStr(maskBuf);
    int prefix = MaskToPrefix(maskBuf);
    if (prefix < 0) prefix = 24;

    int i;
    for (i = 0; i < a->ipCount; i++) {
        char entry[128];
        sprintf(entry, "%s/%d (%s)", a->ips[i], prefix, maskBuf[0] ? maskBuf : "255.255.255.0");
        SendMessageA(g_hLst, LB_ADDSTRING, 0, (LPARAM)entry);
    }

    if (a->gw[0]) SetWindowTextA(g_hGw, a->gw);

    if (a->dnsCount > 0) {
        char dnsJoined[512] = "";
        for (i = 0; i < a->dnsCount; i++) {
            if (i > 0) strcat(dnsJoined, ", ");
            strcat(dnsJoined, a->dns[i]);
        }
        SetWindowTextA(g_hDns, dnsJoined);
    }

    char status[256];
    sprintf(status, "Karta: %s | DHCP: %s | Adresow IPv4: %d", a->name, a->dhcp, a->ipCount);
    SetWindowTextA(g_hStatus, status);
}

static void ApplyStaticIP(void) {
    int idx = (int)SendMessageA(g_hCmb, CB_GETCURSEL, 0, 0);
    if (idx < 0 || idx >= g_adapterCount) return;
    AdapterInfo* a = &g_adapters[idx];

    int count = (int)SendMessageA(g_hLst, LB_GETCOUNT, 0, 0);
    if (count <= 0) {
        MessageBoxA(g_hLst, "Dodaj co najmniej jeden adres IP.", "Uwaga", MB_OK | MB_ICONWARNING);
        return;
    }

    char gw[64] = "";
    GetWindowTextA(g_hGw, gw, sizeof(gw));
    TrimStr(gw);

    char cmd[1024];
    DWORD code = 1;
    char outBuf[4096];

    int i;
    for (i = 0; i < count; i++) {
        char item[128], ip[64], mask[64];
        SendMessageA(g_hLst, LB_GETTEXT, (WPARAM)i, (LPARAM)item);

        char* slash = strchr(item, '/');
        char* lparen = strchr(item, '(');
        char* rparen = strchr(item, ')');
        if (!slash || !lparen || !rparen) continue;

        size_t ipLen = (size_t)(slash - item);
        if (ipLen >= sizeof(ip)) ipLen = sizeof(ip) - 1;
        memcpy(ip, item, ipLen); ip[ipLen] = '\0';
        TrimStr(ip);

        size_t mLen = (size_t)(rparen - (lparen + 1));
        if (mLen >= sizeof(mask)) mLen = sizeof(mask) - 1;
        memcpy(mask, lparen + 1, mLen); mask[mLen] = '\0';
        TrimStr(mask);

        if (i == 0) {
            if (gw[0] && IsValidIPv4(gw)) {
                sprintf(cmd, "netsh interface ip set address name=\"%s\" static %s %s %s 1", a->name, ip, mask, gw);
            } else {
                sprintf(cmd, "netsh interface ip set address name=\"%s\" static %s %s", a->name, ip, mask);
            }
        } else {
            sprintf(cmd, "netsh interface ip add address name=\"%s\" %s %s", a->name, ip, mask);
        }

        if (!RunHiddenCmd(cmd, outBuf, sizeof(outBuf), &code) || code != 0) {
            char err[600];
            sprintf(err, "Blad ustawiania IP (%s): kod %lu", ip, (unsigned long)code);
            AppendLog(err);
            MessageBoxA(g_hLst, outBuf[0] ? outBuf : err, "Blad konfiguracji", MB_OK | MB_ICONERROR);
            return;
        }
    }

    char dnsRaw[512];
    GetWindowTextA(g_hDns, dnsRaw, sizeof(dnsRaw));
    TrimStr(dnsRaw);
    if (dnsRaw[0]) {
        char* tok = strtok(dnsRaw, ",");
        int dIdx = 0;
        while (tok) {
            TrimStr(tok);
            if (IsValidIPv4(tok)) {
                if (dIdx == 0) {
                    sprintf(cmd, "netsh interface ip set dns name=\"%s\" static %s primary", a->name, tok);
                } else {
                    sprintf(cmd, "netsh interface ip add dns name=\"%s\" %s index=%d", a->name, tok, dIdx + 1);
                }
                RunHiddenCmd(cmd, outBuf, sizeof(outBuf), &code);
                dIdx++;
            }
            tok = strtok(NULL, ",");
        }
    }

    AppendLog("Ustawiono statyczne IP.");
    ParseNetshConfig();
    SyncSelectedAdapterToUI();
}

static void ApplyDHCP(void) {
    int idx = (int)SendMessageA(g_hCmb, CB_GETCURSEL, 0, 0);
    if (idx < 0 || idx >= g_adapterCount) return;
    AdapterInfo* a = &g_adapters[idx];

    char cmd[512], outBuf[4096];
    DWORD code = 1;

    sprintf(cmd, "netsh interface ip set address name=\"%s\" source=dhcp", a->name);
    if (!RunHiddenCmd(cmd, outBuf, sizeof(outBuf), &code) || code != 0) {
        AppendLog("Blad przelaczania na DHCP.");
        MessageBoxA(g_hLst, outBuf[0] ? outBuf : "Blad DHCP", "Blad", MB_OK | MB_ICONERROR);
        return;
    }

    sprintf(cmd, "netsh interface ip set dns name=\"%s\" source=dhcp", a->name);
    RunHiddenCmd(cmd, outBuf, sizeof(outBuf), &code);

    AppendLog("Przelaczono karte na DHCP.");
    ParseNetshConfig();
    SyncSelectedAdapterToUI();
}

// wodotryski
#define IDC_BTN_PING      120
#define IDC_BTN_COPY_IP   121
#define IDC_BTN_SAVE_LOG  122
#define IDC_CMB_PRESET    123
#define IDC_BTN_APPLY_PRE 124

static void CopySelectedIPToClipboard(void) {
    int sel = (int)SendMessageA(g_hLst, LB_GETCURSEL, 0, 0);
    if (sel < 0) sel = 0;
    char item[128] = "";
    if (SendMessageA(g_hLst, LB_GETTEXT, (WPARAM)sel, (LPARAM)item) == LB_ERR) return;

    char* slash = strchr(item, '/');
    if (slash) *slash = '\0';
    TrimStr(item);

    if (!OpenClipboard(NULL)) return;
    EmptyClipboard();
    size_t len = strlen(item) + 1;
    HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, len);
    if (hMem) {
        memcpy(GlobalLock(hMem), item, len);
        GlobalUnlock(hMem);
        SetClipboardData(CF_TEXT, hMem);
    }
    CloseClipboard();
    AppendLog("Skopiowano IP do schowka.");
}

static void SaveLogToFile(void) {
    char path[MAX_PATH] = "ip_config_log.txt";
    OPENFILENAMEA ofn;
    ZeroMemory(&ofn, sizeof(ofn));
    ofn.lStructSize = sizeof(ofn);
    ofn.lpstrFile = path;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrFilter = "Text Files (*.txt)\0*.txt\0All Files (*.*)\0*.*\0";
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;

    if (GetSaveFileNameA(&ofn)) {
        int len = GetWindowTextLengthA(g_hLog);
        char* buf = (char*)malloc((size_t)len + 1);
        if (buf) {
            GetWindowTextA(g_hLog, buf, len + 1);
            FILE* f = fopen(path, "wb");
            if (f) {
                fwrite(buf, 1, strlen(buf), f);
                fclose(f);
                AppendLog("Zapisano log do pliku.");
            }
            free(buf);
        }
    }
}

static void PingTargetFromInput(void) {
    char ip[64] = "";
    GetWindowTextA(g_hIp, ip, sizeof(ip));
    TrimStr(ip);
    if (!IsValidIPv4(ip)) {
        MessageBoxA(NULL, "Wpisz poprawny adres IPv4 w polu Adres IP.", "Ping", MB_OK | MB_ICONWARNING);
        return;
    }

    char cmd[256], outBuf[2048];
    DWORD code = 1;
    sprintf(cmd, "ping -n 1 -w 1000 %s", ip);
    if (RunHiddenCmd(cmd, outBuf, sizeof(outBuf), &code) && code == 0) {
        AppendLog("PING OK -> odpowiedzi z celu.");
        MessageBoxA(NULL, "Host odpowiada (PING OK).", "Ping", MB_OK | MB_ICONINFORMATION);
    } else {
        AppendLog("PING FAIL -> brak odpowiedzi.");
        MessageBoxA(NULL, "Brak odpowiedzi (PING FAIL).", "Ping", MB_OK | MB_ICONWARNING);
    }
}
// koniec wodotrysków */

static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
        case WM_CREATE: {
            g_hFont = CreateFontA(-13, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                  DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                  DEFAULT_QUALITY, DEFAULT_PITCH | FF_DONTCARE, "Tahoma");

            HWND hLbl = CreateWindowA("STATIC", "Karta sieciowa:", WS_CHILD | WS_VISIBLE,
                                    15, 15, 120, 18, hwnd, NULL, NULL, NULL);
            SendMessageA(hLbl, WM_SETFONT, (WPARAM)g_hFont, TRUE);

            g_hCmb = CreateWindowA("COMBOBOX", "", WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST | WS_VSCROLL,
                                   15, 36, 365, 220, hwnd, (HMENU)IDC_CMB_ADAPTER, NULL, NULL);
            SendMessageA(g_hCmb, WM_SETFONT, (WPARAM)g_hFont, TRUE);

            HWND hBtnRef = CreateWindowA("BUTTON", "Odswiez", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                                       390, 35, 80, 25, hwnd, (HMENU)IDC_BTN_REFRESH, NULL, NULL);
            SendMessageA(hBtnRef, WM_SETFONT, (WPARAM)g_hFont, TRUE);

            g_hStatus = CreateWindowA("STATIC", "Tryb / status: -", WS_CHILD | WS_VISIBLE,
                                      15, 68, 455, 30, hwnd, (HMENU)IDC_LBL_STATUS, NULL, NULL);
            SendMessageA(g_hStatus, WM_SETFONT, (WPARAM)g_hFont, TRUE);

            HWND hGrp = CreateWindowA("BUTTON", "Adresy IP na karcie (pierwszy = glowny)",
                                     WS_CHILD | WS_VISIBLE | BS_GROUPBOX,
                                     15, 105, 455, 200, hwnd, NULL, NULL, NULL);
            SendMessageA(hGrp, WM_SETFONT, (WPARAM)g_hFont, TRUE);

            CreateWindowA("STATIC", "Adres IP:", WS_CHILD | WS_VISIBLE, 27, 128, 80, 16, hwnd, NULL, NULL, NULL);
            g_hIp = CreateWindowA("EDIT", "192.168.4.205", WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL,
                                  27, 148, 155, 23, hwnd, (HMENU)IDC_TXT_IP, NULL, NULL);

            CreateWindowA("STATIC", "Maska podsieci:", WS_CHILD | WS_VISIBLE, 193, 128, 100, 16, hwnd, NULL, NULL, NULL);
            g_hMask = CreateWindowA("EDIT", "255.255.254.0", WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL,
                                    193, 148, 145, 23, hwnd, (HMENU)IDC_TXT_MASK, NULL, NULL);

            CreateWindowA("BUTTON", "Dodaj", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                          348, 147, 55, 25, hwnd, (HMENU)IDC_BTN_ADD, NULL, NULL);
            CreateWindowA("BUTTON", "Usun", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                          407, 147, 52, 25, hwnd, (HMENU)IDC_BTN_REMOVE, NULL, NULL);

            g_hLst = CreateWindowA("LISTBOX", "", WS_CHILD | WS_VISIBLE | WS_BORDER | LBS_NOTIFY | WS_VSCROLL,
                                   27, 181, 432, 86, hwnd, (HMENU)IDC_LST_IPS, NULL, NULL);

            CreateWindowA("BUTTON", "Wczytaj aktualne", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                          27, 272, 140, 24, hwnd, (HMENU)IDC_BTN_LOAD, NULL, NULL);
            CreateWindowA("BUTTON", "Wyczysc liste", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                          175, 272, 110, 24, hwnd, (HMENU)IDC_BTN_CLEAR, NULL, NULL);

            CreateWindowA("STATIC", "Brama domyslna:", WS_CHILD | WS_VISIBLE, 15, 316, 150, 16, hwnd, NULL, NULL, NULL);
            g_hGw = CreateWindowA("EDIT", "", WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL,
                                 15, 337, 215, 23, hwnd, (HMENU)IDC_TXT_GW, NULL, NULL);

            CreateWindowA("STATIC", "DNS (po przecinku):", WS_CHILD | WS_VISIBLE, 255, 316, 160, 16, hwnd, NULL, NULL, NULL);
            g_hDns = CreateWindowA("EDIT", "", WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL,
                                  255, 337, 215, 23, hwnd, (HMENU)IDC_TXT_DNS, NULL, NULL);

            CreateWindowA("BUTTON", "Ustaw statyczne IP", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                          15, 377, 220, 34, hwnd, (HMENU)IDC_BTN_STATIC, NULL, NULL);
            CreateWindowA("BUTTON", "Ustaw DHCP", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                          250, 377, 220, 34, hwnd, (HMENU)IDC_BTN_DHCP, NULL, NULL);

            g_hLog = CreateWindowA("EDIT", "", WS_CHILD | WS_VISIBLE | WS_BORDER | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY | WS_VSCROLL,
                                   15, 423, 455, 88, hwnd, (HMENU)IDC_TXT_LOG, NULL, NULL);

            RefreshAdaptersUI();
            SyncSelectedAdapterToUI();
            if (!IsElevated()) {
                AppendLog("UWAGA: Brak uprawnien administratora (zmiana IP wymaga UAC).");
            } else {
                AppendLog("Gotowe (tryb administratora).");
            }
            break;
        }

        case WM_COMMAND: {
            WORD id = LOWORD(wParam);
            WORD code = HIWORD(wParam);

            if (id == IDC_CMB_ADAPTER && code == CBN_SELCHANGE) {
                SyncSelectedAdapterToUI();
            } else if (id == IDC_BTN_REFRESH) {
                RefreshAdaptersUI();
                SyncSelectedAdapterToUI();
                AppendLog("Odswiezono liste kart.");
            } else if (id == IDC_BTN_LOAD) {
                ParseNetshConfig();
                SyncSelectedAdapterToUI();
                AppendLog("Wczytano aktualne adresy z karty.");
            } else if (id == IDC_BTN_CLEAR) {
                SendMessageA(g_hLst, LB_RESETCONTENT, 0, 0);
                AppendLog("Wyczyszczono liste adresow w oknie.");
            } else if (id == IDC_BTN_ADD) {
                char ip[64], mask[64];
                GetWindowTextA(g_hIp, ip, sizeof(ip));
                GetWindowTextA(g_hMask, mask, sizeof(mask));
                TrimStr(ip); TrimStr(mask);
                if (!IsValidIPv4(ip)) {
                    MessageBoxA(hwnd, "Podaj poprawny adres IPv4.", "Blad", MB_OK | MB_ICONWARNING);
                    break;
                }
                int prefix = MaskToPrefix(mask);
                if (prefix < 0) {
                    MessageBoxA(hwnd, "Nieprawidlowa maska podsieci.", "Blad maski", MB_OK | MB_ICONWARNING);
                    break;
                }
                char entry[128];
                sprintf(entry, "%s/%d (%s)", ip, prefix, mask);
                SendMessageA(g_hLst, LB_ADDSTRING, 0, (LPARAM)entry);
            } else if (id == IDC_BTN_REMOVE) {
                int sel = (int)SendMessageA(g_hLst, LB_GETCURSEL, 0, 0);
                if (sel >= 0) SendMessageA(g_hLst, LB_DELETESTRING, (WPARAM)sel, 0);
            } else if (id == IDC_BTN_STATIC) {
                if (!IsElevated()) {
                    if (MessageBoxA(hwnd, "Wymagane uprawnienia administratora. Uruchomic ponownie jako administrator?", "UAC", MB_YESNO | MB_ICONQUESTION) == IDYES) {
                        if (RelaunchAsAdmin()) PostQuitMessage(0);
                    }
                    break;
                }
                ApplyStaticIP();
            } else if (id == IDC_BTN_DHCP) {
                if (!IsElevated()) {
                    if (MessageBoxA(hwnd, "Wymagane uprawnienia administratora. Uruchomic ponownie jako administrator?", "UAC", MB_YESNO | MB_ICONQUESTION) == IDYES) {
                        if (RelaunchAsAdmin()) PostQuitMessage(0);
                    }
                    break;
                }
                ApplyDHCP();
// wodotryski
            } else if (id == IDC_BTN_PING) {
                  PingTargetFromInput();
            } else if (id == IDC_BTN_COPY_IP) {
                  CopySelectedIPToClipboard();
            } else if (id == IDC_BTN_SAVE_LOG) {
                  SaveLogToFile();
// koniec wodotryskow
            }
            break;
        }
        case WM_DESTROY:
            if (g_hFont) DeleteObject(g_hFont);
            PostQuitMessage(0);
            break;
    }
    return DefWindowProcA(hwnd, msg, wParam, lParam);
}

int WINAPI WinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPSTR lpCmdLine, int nCmdShow) {

    WNDCLASSA wc;
    ZeroMemory(&wc, sizeof(wc));
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInstance;
    wc.lpszClassName = "IPConfigToolWnd";
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);

    RegisterClassA(&wc);

    HWND hwnd = CreateWindowExA(0, "IPConfigToolWnd", "IP Config Tool (Dev-C++ Win32)",
                                WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
                                CW_USEDEFAULT, CW_USEDEFAULT, 500, 600,
                                NULL, NULL, hInstance, NULL);
// bajery
                CreateWindowA("BUTTON", "Ping IP", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                               15, 520, 95, 28, hwnd, (HMENU)IDC_BTN_PING, NULL, NULL);

                CreateWindowA("BUTTON", "Kopiuj IP", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                               118, 520, 105, 28, hwnd, (HMENU)IDC_BTN_COPY_IP, NULL, NULL);

                CreateWindowA("BUTTON", "Zapisz log", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                               231, 520, 105, 28, hwnd, (HMENU)IDC_BTN_SAVE_LOG, NULL, NULL);
// koniec bajerow
    ShowWindow(hwnd, nCmdShow);
    UpdateWindow(hwnd);



    MSG msg;
    while (GetMessageA(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageA(&msg);
    }
    return (int)msg.wParam;
}
