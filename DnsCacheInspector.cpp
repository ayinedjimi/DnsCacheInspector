/*
Tool: DnsCacheInspector
File: DnsCacheInspector.cpp
Author: Ayi NEDJIMI Consultants
URL: https://www.ayinedjimi-consultants.fr
Version: 1.0
Description:
  Lit le cache DNS local Windows et effectue des résolutions autoritaires pour comparer
  les résultats. Permet de détecter des détournements DNS (DNS hijacking, poisoning)
  en identifiant des incohérences entre cache local et serveurs autoritaires.
Prerequisites:
  - Windows 10 / Windows Server 2016+ (x64)
  - Visual Studio Developer Command Prompt (x64)
  - Accès réseau pour requêtes DNS
Notes:
  - Outil en mode audit par défaut. Voir section LAB-CONTROLLED dans README pour démonstration en VM isolée.

WinToolsSuite – Security Tools for Network & Pentest
Developed by Ayi NEDJIMI Consultants
https://www.ayinedjimi-consultants.fr
© 2025 – Cybersecurity Research & Training
*/

#define UNICODE
#define _UNICODE
#define WIN32_LEAN_AND_MEAN

#include <windows.h>
#include <windns.h>
#include <commctrl.h>
#include <iphlpapi.h>
#include <string>
#include <vector>
#include <sstream>
#include <fstream>
#include <thread>
#include <mutex>
#include <map>

#pragma comment(lib, "dnsapi.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "ws2_32.lib")

#define WM_TOOL_RESULT   (WM_APP + 200)
#define WM_TOOL_ERROR    (WM_APP + 201)

#define IDC_LISTVIEW     1001
#define IDC_EDIT_DOMAIN  1002
#define IDC_BTN_CHECK    1003
#define IDC_BTN_EXPORT   1004
#define IDC_BTN_CLEAR    1005
#define ID_FILE_EXPORT   2001
#define ID_FILE_EXIT     2002
#define ID_HELP_ABOUT    2003

struct DnsEntry {
    std::wstring domain;
    std::wstring cacheIp;
    std::wstring authoritativeIp;
    std::wstring status;
    std::wstring notes;
};

HWND g_hwnd = NULL;
HWND g_hwndList = NULL;
HWND g_hwndEdit = NULL;
std::vector<DnsEntry> g_entries;
std::mutex g_mutex;
std::wofstream g_logFile;
bool g_checking = false;
std::thread g_checkThread;

void LogMessage(const std::wstring& msg) {
    SYSTEMTIME st;
    GetLocalTime(&st);
    wchar_t timeBuf[100];
    swprintf_s(timeBuf, L"[%04d-%02d-%02d %02d:%02d:%02d] ",
               st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    if (g_logFile.is_open()) {
        g_logFile << timeBuf << msg << std::endl;
        g_logFile.flush();
    }
}

void InitLog() {
    wchar_t tempPath[MAX_PATH];
    GetTempPathW(MAX_PATH, tempPath);
    std::wstring logPath = std::wstring(tempPath) + L"WinTools_DnsCacheInspector_log.txt";
    g_logFile.open(logPath, std::ios::app);
    LogMessage(L"=== DnsCacheInspector démarré ===");
}

std::wstring IpToString(DWORD ip) {
    std::wstringstream wss;
    wss << (ip & 0xFF) << L"."
        << ((ip >> 8) & 0xFF) << L"."
        << ((ip >> 16) & 0xFF) << L"."
        << ((ip >> 24) & 0xFF);
    return wss.str();
}

std::wstring ResolveViaDnsQuery(const std::wstring& domain) {
    PDNS_RECORD pDnsRecord = NULL;

    DNS_STATUS status = DnsQuery_W(domain.c_str(),
                                    DNS_TYPE_A,
                                    DNS_QUERY_STANDARD,
                                    NULL,
                                    &pDnsRecord,
                                    NULL);

    if (status != 0 || !pDnsRecord) {
        return L"Échec résolution";
    }

    std::wstring result;
    PDNS_RECORD pCurrent = pDnsRecord;
    while (pCurrent) {
        if (pCurrent->wType == DNS_TYPE_A) {
            IN_ADDR addr;
            addr.S_un.S_addr = pCurrent->Data.A.IpAddress;
            wchar_t ipBuf[64];
            swprintf_s(ipBuf, L"%d.%d.%d.%d",
                       addr.S_un.S_un_b.s_b1,
                       addr.S_un.S_un_b.s_b2,
                       addr.S_un.S_un_b.s_b3,
                       addr.S_un.S_un_b.s_b4);
            if (!result.empty()) result += L"; ";
            result += ipBuf;
        }
        pCurrent = pCurrent->pNext;
    }

    DnsRecordListFree(pDnsRecord, DnsFreeRecordList);

    if (result.empty()) result = L"Aucune IP trouvée";
    return result;
}

std::wstring ResolveAuthoritatively(const std::wstring& domain) {
    // Utilise Google DNS public 8.8.8.8 pour résolution autoritaire
    IP4_ARRAY dnsServers;
    dnsServers.AddrCount = 1;
    dnsServers.AddrArray[0] = 0x08080808; // 8.8.8.8

    PDNS_RECORD pDnsRecord = NULL;

    DNS_STATUS status = DnsQuery_W(domain.c_str(),
                                    DNS_TYPE_A,
                                    DNS_QUERY_BYPASS_CACHE,
                                    &dnsServers,
                                    &pDnsRecord,
                                    NULL);

    if (status != 0 || !pDnsRecord) {
        return L"Échec résolution autoritaire";
    }

    std::wstring result;
    PDNS_RECORD pCurrent = pDnsRecord;
    while (pCurrent) {
        if (pCurrent->wType == DNS_TYPE_A) {
            IN_ADDR addr;
            addr.S_un.S_addr = pCurrent->Data.A.IpAddress;
            wchar_t ipBuf[64];
            swprintf_s(ipBuf, L"%d.%d.%d.%d",
                       addr.S_un.S_un_b.s_b1,
                       addr.S_un.S_un_b.s_b2,
                       addr.S_un.S_un_b.s_b3,
                       addr.S_un.S_un_b.s_b4);
            if (!result.empty()) result += L"; ";
            result += ipBuf;
        }
        pCurrent = pCurrent->pNext;
    }

    DnsRecordListFree(pDnsRecord, DnsFreeRecordList);

    if (result.empty()) result = L"Aucune IP trouvée";
    return result;
}

void CheckDomain(const std::wstring& domain) {
    LogMessage(L"Vérification domaine: " + domain);

    DnsEntry entry = {};
    entry.domain = domain;

    // Résolution via cache local (standard)
    entry.cacheIp = ResolveViaDnsQuery(domain);

    // Résolution autoritaire (bypass cache)
    entry.authoritativeIp = ResolveAuthoritatively(domain);

    // Comparaison
    if (entry.cacheIp == entry.authoritativeIp) {
        entry.status = L"✓ OK";
        entry.notes = L"Cohérent";
    } else if (entry.cacheIp.find(L"Échec") != std::wstring::npos ||
               entry.authoritativeIp.find(L"Échec") != std::wstring::npos) {
        entry.status = L"⚠ Erreur";
        entry.notes = L"Impossible de comparer";
    } else {
        entry.status = L"✗ ALERTE";
        entry.notes = L"Incohérence détectée - possible hijacking";
        LogMessage(L"ALERTE: Incohérence DNS pour " + domain);
    }

    {
        std::lock_guard<std::mutex> lock(g_mutex);
        g_entries.push_back(entry);
    }

    PostMessageW(g_hwnd, WM_TOOL_RESULT, 0, 0);
    LogMessage(L"Vérification terminée: " + domain);
}

void CheckThread(std::wstring domain) {
    CheckDomain(domain);
    g_checking = false;
}

void UpdateListView() {
    ListView_DeleteAllItems(g_hwndList);

    std::lock_guard<std::mutex> lock(g_mutex);

    int index = 0;
    for (const auto& entry : g_entries) {
        LVITEMW lvi = {};
        lvi.mask = LVIF_TEXT;
        lvi.iItem = index;
        lvi.iSubItem = 0;
        lvi.pszText = const_cast<LPWSTR>(entry.domain.c_str());
        ListView_InsertItem(g_hwndList, &lvi);

        ListView_SetItemText(g_hwndList, index, 1, const_cast<LPWSTR>(entry.cacheIp.c_str()));
        ListView_SetItemText(g_hwndList, index, 2, const_cast<LPWSTR>(entry.authoritativeIp.c_str()));
        ListView_SetItemText(g_hwndList, index, 3, const_cast<LPWSTR>(entry.status.c_str()));
        ListView_SetItemText(g_hwndList, index, 4, const_cast<LPWSTR>(entry.notes.c_str()));

        index++;
    }
}

void ExportToCsv(const std::wstring& filename) {
    std::wofstream file(filename);
    if (!file.is_open()) {
        MessageBoxW(g_hwnd, L"Impossible de créer le fichier CSV", L"Erreur", MB_OK | MB_ICONERROR);
        return;
    }

    file.put(0xFEFF);
    file << L"Domaine,IP Cache,IP Autoritaire,Statut,Notes\n";

    std::lock_guard<std::mutex> lock(g_mutex);
    for (const auto& entry : g_entries) {
        file << L"\"" << entry.domain << L"\",";
        file << L"\"" << entry.cacheIp << L"\",";
        file << L"\"" << entry.authoritativeIp << L"\",";
        file << L"\"" << entry.status << L"\",";
        file << L"\"" << entry.notes << L"\"\n";
    }

    file.close();
    MessageBoxW(g_hwnd, L"Export CSV réussi", L"Information", MB_OK | MB_ICONINFORMATION);
    LogMessage(L"Export CSV: " + filename);
}

void ShowAboutDialog() {
    MessageBoxW(g_hwnd,
        L"DnsCacheInspector v1.0\n\n"
        L"Détecte les incohérences DNS entre cache local et résolutions autoritaires\n\n"
        L"WinToolsSuite – Security Tools for Network & Pentest\n"
        L"Developed by Ayi NEDJIMI Consultants\n"
        L"https://www.ayinedjimi-consultants.fr\n"
        L"© 2025 – Cybersecurity Research & Training",
        L"À propos",
        MB_OK | MB_ICONINFORMATION);
}

void InitListView(HWND hwndList) {
    LVCOLUMNW lvc = {};
    lvc.mask = LVCF_TEXT | LVCF_WIDTH;

    lvc.cx = 200;
    lvc.pszText = const_cast<LPWSTR>(L"Domaine");
    ListView_InsertColumn(hwndList, 0, &lvc);

    lvc.cx = 180;
    lvc.pszText = const_cast<LPWSTR>(L"IP Cache local");
    ListView_InsertColumn(hwndList, 1, &lvc);

    lvc.cx = 180;
    lvc.pszText = const_cast<LPWSTR>(L"IP Autoritaire");
    ListView_InsertColumn(hwndList, 2, &lvc);

    lvc.cx = 100;
    lvc.pszText = const_cast<LPWSTR>(L"Statut");
    ListView_InsertColumn(hwndList, 3, &lvc);

    lvc.cx = 280;
    lvc.pszText = const_cast<LPWSTR>(L"Notes");
    ListView_InsertColumn(hwndList, 4, &lvc);

    ListView_SetExtendedListViewStyle(hwndList, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);
}

LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
        case WM_CREATE: {
            HMENU hMenu = CreateMenu();
            HMENU hFileMenu = CreateMenu();
            AppendMenuW(hFileMenu, MF_STRING, ID_FILE_EXPORT, L"&Exporter CSV...");
            AppendMenuW(hFileMenu, MF_SEPARATOR, 0, NULL);
            AppendMenuW(hFileMenu, MF_STRING, ID_FILE_EXIT, L"&Quitter");
            AppendMenuW(hMenu, MF_POPUP, (UINT_PTR)hFileMenu, L"&Fichier");

            HMENU hHelpMenu = CreateMenu();
            AppendMenuW(hHelpMenu, MF_STRING, ID_HELP_ABOUT, L"&À propos...");
            AppendMenuW(hMenu, MF_POPUP, (UINT_PTR)hHelpMenu, L"&Aide");
            SetMenu(hwnd, hMenu);

            CreateWindowExW(0, L"STATIC", L"Domaine:",
                WS_CHILD | WS_VISIBLE,
                10, 15, 80, 20,
                hwnd, NULL, GetModuleHandle(NULL), NULL);

            g_hwndEdit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"www.example.com",
                WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL,
                90, 12, 400, 24,
                hwnd, (HMENU)IDC_EDIT_DOMAIN, GetModuleHandle(NULL), NULL);

            CreateWindowExW(0, L"BUTTON", L"Vérifier",
                WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                500, 12, 100, 24,
                hwnd, (HMENU)IDC_BTN_CHECK, GetModuleHandle(NULL), NULL);

            g_hwndList = CreateWindowExW(0, WC_LISTVIEWW, L"",
                WS_CHILD | WS_VISIBLE | WS_BORDER | LVS_REPORT,
                10, 50, 980, 380,
                hwnd, (HMENU)IDC_LISTVIEW, GetModuleHandle(NULL), NULL);
            InitListView(g_hwndList);

            CreateWindowExW(0, L"BUTTON", L"Exporter CSV",
                WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                10, 440, 150, 30,
                hwnd, (HMENU)IDC_BTN_EXPORT, GetModuleHandle(NULL), NULL);

            CreateWindowExW(0, L"BUTTON", L"Effacer",
                WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                170, 440, 150, 30,
                hwnd, (HMENU)IDC_BTN_CLEAR, GetModuleHandle(NULL), NULL);

            break;
        }

        case WM_COMMAND: {
            int wmId = LOWORD(wParam);
            switch (wmId) {
                case IDC_BTN_CHECK: {
                    if (g_checking) {
                        MessageBoxW(hwnd, L"Une vérification est déjà en cours", L"Information", MB_OK);
                        break;
                    }

                    wchar_t domain[512] = {};
                    GetWindowTextW(g_hwndEdit, domain, 512);
                    if (wcslen(domain) == 0) {
                        MessageBoxW(hwnd, L"Veuillez entrer un domaine", L"Erreur", MB_OK | MB_ICONERROR);
                        break;
                    }

                    g_checking = true;
                    if (g_checkThread.joinable()) g_checkThread.join();
                    g_checkThread = std::thread(CheckThread, std::wstring(domain));
                    break;
                }

                case IDC_BTN_EXPORT:
                case ID_FILE_EXPORT: {
                    wchar_t filename[MAX_PATH] = L"dns_check.csv";
                    OPENFILENAMEW ofn = {};
                    ofn.lStructSize = sizeof(ofn);
                    ofn.hwndOwner = hwnd;
                    ofn.lpstrFile = filename;
                    ofn.nMaxFile = MAX_PATH;
                    ofn.lpstrFilter = L"CSV Files\0*.csv\0All Files\0*.*\0";
                    ofn.Flags = OFN_OVERWRITEPROMPT;
                    if (GetSaveFileNameW(&ofn)) {
                        ExportToCsv(filename);
                    }
                    break;
                }

                case IDC_BTN_CLEAR:
                    {
                        std::lock_guard<std::mutex> lock(g_mutex);
                        g_entries.clear();
                    }
                    UpdateListView();
                    LogMessage(L"Résultats effacés");
                    break;

                case ID_FILE_EXIT:
                    PostMessageW(hwnd, WM_CLOSE, 0, 0);
                    break;

                case ID_HELP_ABOUT:
                    ShowAboutDialog();
                    break;
            }
            break;
        }

        case WM_TOOL_RESULT:
            UpdateListView();
            break;

        case WM_DESTROY:
            g_checking = false;
            if (g_checkThread.joinable()) g_checkThread.join();
            if (g_logFile.is_open()) {
                LogMessage(L"=== DnsCacheInspector arrêté ===");
                g_logFile.close();
            }
            PostQuitMessage(0);
            break;

        default:
            return DefWindowProcW(hwnd, msg, wParam, lParam);
    }
    return 0;
}

int APIENTRY wWinMain(HINSTANCE hInstance, HINSTANCE, LPWSTR, int nCmdShow) {
    InitLog();

    INITCOMMONCONTROLSEX icex = {};
    icex.dwSize = sizeof(icex);
    icex.dwICC = ICC_LISTVIEW_CLASSES;
    InitCommonControlsEx(&icex);

    WNDCLASSEXW wc = {};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInstance;
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = L"DnsCacheInspector";

    RegisterClassExW(&wc);

    g_hwnd = CreateWindowExW(0, L"DnsCacheInspector",
        L"DnsCacheInspector - Détection Hijacking DNS",
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 1020, 540,
        NULL, NULL, hInstance, NULL);

    if (!g_hwnd) return 1;

    ShowWindow(g_hwnd, nCmdShow);
    UpdateWindow(g_hwnd);

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    return (int)msg.wParam;
}
