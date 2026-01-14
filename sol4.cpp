// File: win_io_lab.cpp
// Build: cl /EHsc /W4 /DUNICODE /DWIN32_LEAN_AND_MEAN win_io_lab.cpp /link Advapi32.lib
// Usage:
//   1) Attributes:    win_io_lab.exe attrs <path>
//   2) Copy buffered: win_io_lab.exe copy_c <src> <dst> [bufKB=1024]
//   3) Copy WinAPI:   win_io_lab.exe copy_winapi <src> <dst> [bufKB=1024]
//   4) Async I/O:     win_io_lab.exe async <src1> <dst1> <src2> <dst2> ... [bufKB=1024]
//      (pairs of src/dst; at least one pair)

#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <sddl.h>        // ConvertSidToStringSid
#include <aclapi.h>      // GetSecurityInfo
#include <cstdio>
#include <string>
#include <vector>
#include <iostream>
#include <iomanip>
#include <chrono>

static std::wstring WErr(DWORD code) {
    LPWSTR msg = nullptr;
    DWORD len = FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                               nullptr, code, 0, (LPWSTR)&msg, 0, nullptr);
    std::wstring s = (len && msg) ? std::wstring(msg, len) : L"Unknown error";
    if (msg) LocalFree(msg);
    return s;
}

static void PrintFileTimes(HANDLE h) {
    FILETIME ftCreate{}, ftAccess{}, ftWrite{};
    if (!GetFileTime(h, &ftCreate, &ftAccess, &ftWrite)) {
        std::wcout << L"  Times: error " << WErr(GetLastError()) << L"\n";
        return;
    }
    auto toLocal = [](FILETIME ft) {
        FILETIME local{};
        SYSTEMTIME st{};
        FileTimeToLocalFileTime(&ft, &local);
        FileTimeToSystemTime(&local, &st);
        wchar_t buf[64];
        swprintf(buf, 64, L"%04u-%02u-%02u %02u:%02u:%02u",
                 st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
        return std::wstring(buf);
    };
    std::wcout << L"  Created:      " << toLocal(ftCreate) << L"\n";
    std::wcout << L"  Last access:  " << toLocal(ftAccess) << L"\n";
    std::wcout << L"  Last write:   " << toLocal(ftWrite)  << L"\n";
}

static void CmdAttributes(const std::wstring& path) {
    DWORD attrs = GetFileAttributesW(path.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        std::wcout << L"GetFileAttributes failed: " << WErr(GetLastError()) << L"\n";
        return;
    }
    std::wcout << L"Attributes for: " << path << L"\n";
    std::wcout << L"  Flags: ";
    if (attrs & FILE_ATTRIBUTE_READONLY)   std::wcout << L"[READONLY] ";
    if (attrs & FILE_ATTRIBUTE_HIDDEN)     std::wcout << L"[HIDDEN] ";
    if (attrs & FILE_ATTRIBUTE_SYSTEM)     std::wcout << L"[SYSTEM] ";
    if (attrs & FILE_ATTRIBUTE_ARCHIVE)    std::wcout << L"[ARCHIVE] ";
    if (attrs & FILE_ATTRIBUTE_DIRECTORY)  std::wcout << L"[DIRECTORY] ";
    if (attrs & FILE_ATTRIBUTE_NORMAL)     std::wcout << L"[NORMAL] ";
    if (attrs & FILE_ATTRIBUTE_TEMPORARY)  std::wcout << L"[TEMPORARY] ";
    if (attrs & FILE_ATTRIBUTE_COMPRESSED) std::wcout << L"[COMPRESSED] ";
    if (attrs & FILE_ATTRIBUTE_ENCRYPTED)  std::wcout << L"[ENCRYPTED] ";
    if (attrs & FILE_ATTRIBUTE_OFFLINE)    std::wcout << L"[OFFLINE] ";
    if (attrs & FILE_ATTRIBUTE_NOT_CONTENT_INDEXED) std::wcout << L"[NOT_CONTENT_INDEXED] ";
    if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) std::wcout << L"[REPARSE_POINT] ";
    if (attrs & FILE_ATTRIBUTE_INTEGRITY_STREAM) std::wcout << L"[INTEGRITY_STREAM] ";
    if (attrs & FILE_ATTRIBUTE_NO_SCRUB_DATA) std::wcout << L"[NO_SCRUB_DATA] ";
    std::wcout << L"\n";

    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        std::wcout << L"CreateFile for size/time failed: " << WErr(GetLastError()) << L"\n";
        return;
    }

    // Size (GetFileSize)
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(h, &size)) {
        std::wcout << L"GetFileSizeEx failed: " << WErr(GetLastError()) << L"\n";
    } else {
        std::wcout << L"  Size: " << size.QuadPart << L" bytes\n";
    }

    // Times (GetFileTime)
    PrintFileTimes(h);

    // Security info (GetSecurityInfo)
    PSECURITY_DESCRIPTOR psd = nullptr;
    PSID owner = nullptr, group = nullptr;
    PACL dacl = nullptr, sacl = nullptr;
    DWORD rc = GetSecurityInfo(h, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                               &owner, &group, &dacl, &sacl, &psd);
    if (rc != ERROR_SUCCESS) {
        std::wcout << L"GetSecurityInfo failed: " << WErr(rc) << L"\n";
    } else {
        LPWSTR ownerStr = nullptr;
        if (owner && ConvertSidToStringSidW(owner, &ownerStr)) {
            std::wcout << L"  Owner SID: " << ownerStr << L"\n";
            LocalFree(ownerStr);
        } else {
            std::wcout << L"  Owner SID: unavailable\n";
        }
        // Simple DACL presence
        std::wcout << L"  DACL present: " << (dacl ? L"yes" : L"no") << L"\n";
        if (psd) LocalFree(psd);
    }

    CloseHandle(h);
}

static double NowPerf() {
    static LARGE_INTEGER freq{};
    static bool init = false;
    if (!init) { QueryPerformanceFrequency(&freq); init = true; }
    LARGE_INTEGER t{};
    QueryPerformanceCounter(&t);
    return double(t.QuadPart) / double(freq.QuadPart);
}

static bool CopyBufferedC(const std::wstring& src, const std::wstring& dst, size_t bufKB, double& secondsOut) {
    auto start = NowPerf();

    FILE* fsrc = _wfopen(src.c_str(), L"rb");
    if (!fsrc) { std::wcerr << L"fopen src failed\n"; return false; }
    FILE* fdst = _wfopen(dst.c_str(), L"wb");
    if (!fdst) { std::wcerr << L"fopen dst failed\n"; fclose(fsrc); return false; }

    std::vector<unsigned char> buf(bufKB * 1024);
    size_t r;
    while ((r = fread(buf.data(), 1, buf.size(), fsrc)) > 0) {
        size_t w = fwrite(buf.data(), 1, r, fdst);
        if (w != r) { std::wcerr << L"fwrite failed\n"; fclose(fsrc); fclose(fdst); return false; }
    }

    fclose(fsrc);
    fclose(fdst);

    secondsOut = NowPerf() - start;
    return true;
}

static bool CopyWinAPI(const std::wstring& src, const std::wstring& dst, size_t bufKB, double& secondsOut) {
    auto start = NowPerf();

    HANDLE hsrc = CreateFileW(src.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                              FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (hsrc == INVALID_HANDLE_VALUE) { std::wcerr << L"CreateFile src failed: " << WErr(GetLastError()) << L"\n"; return false; }
    HANDLE hdst = CreateFileW(dst.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                              FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (hdst == INVALID_HANDLE_VALUE) { std::wcerr << L"CreateFile dst failed: " << WErr(GetLastError()) << L"\n"; CloseHandle(hsrc); return false; }

    std::vector<unsigned char> buf(bufKB * 1024);
    DWORD read = 0, written = 0;
    BOOL ok;
    for (;;) {
        ok = ReadFile(hsrc, buf.data(), (DWORD)buf.size(), &read, nullptr);
        if (!ok) { std::wcerr << L"ReadFile failed: " << WErr(GetLastError()) << L"\n"; CloseHandle(hsrc); CloseHandle(hdst); return false; }
        if (read == 0) break;
        ok = WriteFile(hdst, buf.data(), read, &written, nullptr);
        if (!ok || written != read) { std::wcerr << L"WriteFile failed: " << WErr(GetLastError()) << L"\n"; CloseHandle(hsrc); CloseHandle(hdst); return false; }
    }

    CloseHandle(hsrc);
    CloseHandle(hdst);

    secondsOut = NowPerf() - start;
    return true;
}

struct AsyncPair {
    HANDLE hsrc = INVALID_HANDLE_VALUE;
    HANDLE hdst = INVALID_HANDLE_VALUE;
    OVERLAPPED ovRead{}, ovWrite{};
    std::vector<unsigned char> buf;
    DWORD bytesRead = 0;
    ULONGLONG offset = 0;
    HANDLE hReadEvent = nullptr;
    HANDLE hWriteEvent = nullptr;
    bool done = false;
};

static bool SetupAsyncPair(const std::wstring& src, const std::wstring& dst, size_t bufKB, AsyncPair& ap) {
    ap.hsrc = CreateFileW(src.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                          FILE_FLAG_OVERLAPPED | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (ap.hsrc == INVALID_HANDLE_VALUE) { std::wcerr << L"CreateFile src failed: " << WErr(GetLastError()) << L"\n"; return false; }
    ap.hdst = CreateFileW(dst.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                          FILE_FLAG_OVERLAPPED | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (ap.hdst == INVALID_HANDLE_VALUE) { std::wcerr << L"CreateFile dst failed: " << WErr(GetLastError()) << L"\n"; CloseHandle(ap.hsrc); return false; }

    ap.hReadEvent  = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    ap.hWriteEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!ap.hReadEvent || !ap.hWriteEvent) {
        std::wcerr << L"CreateEvent failed\n";
        if (ap.hReadEvent) CloseHandle(ap.hReadEvent);
        if (ap.hWriteEvent) CloseHandle(ap.hWriteEvent);
        CloseHandle(ap.hsrc); CloseHandle(ap.hdst);
        return false;
    }

    ZeroMemory(&ap.ovRead, sizeof(OVERLAPPED));
    ZeroMemory(&ap.ovWrite, sizeof(OVERLAPPED));
    ap.ovRead.hEvent  = ap.hReadEvent;
    ap.ovWrite.hEvent = ap.hWriteEvent;
    ap.buf.resize(bufKB * 1024);
    ap.offset = 0;
    ap.done = false;
    return true;
}

static void CleanupAsyncPair(AsyncPair& ap) {
    if (ap.hsrc != INVALID_HANDLE_VALUE) CloseHandle(ap.hsrc);
    if (ap.hdst != INVALID_HANDLE_VALUE) CloseHandle(ap.hdst);
    if (ap.hReadEvent) CloseHandle(ap.hReadEvent);
    if (ap.hWriteEvent) CloseHandle(ap.hWriteEvent);
}

static bool StartAsyncRead(AsyncPair& ap) {
    ResetEvent(ap.hReadEvent);
    ap.ovRead.Offset     = (DWORD)(ap.offset & 0xFFFFFFFF);
    ap.ovRead.OffsetHigh = (DWORD)((ap.offset >> 32) & 0xFFFFFFFF);
    DWORD br = 0;
    BOOL ok = ReadFile(ap.hsrc, ap.buf.data(), (DWORD)ap.buf.size(), nullptr, &ap.ovRead);
    if (!ok) {
        DWORD err = GetLastError();
        if (err != ERROR_IO_PENDING) { std::wcerr << L"Async ReadFile failed: " << WErr(err) << L"\n"; return false; }
    }
    return true;
}

static bool StartAsyncWrite(AsyncPair& ap) {
    ResetEvent(ap.hWriteEvent);
    ap.ovWrite.Offset     = (DWORD)(ap.offset & 0xFFFFFFFF);
    ap.ovWrite.OffsetHigh = (DWORD)((ap.offset >> 32) & 0xFFFFFFFF);
    BOOL ok = WriteFile(ap.hdst, ap.buf.data(), ap.bytesRead, nullptr, &ap.ovWrite);
    if (!ok) {
        DWORD err = GetLastError();
        if (err != ERROR_IO_PENDING) { std::wcerr << L"Async WriteFile failed: " << WErr(err) << L"\n"; return false; }
    }
    return true;
}

static bool ProcessAsyncPairs(std::vector<AsyncPair>& pairs) {
    // Kick off initial reads
    for (auto& ap : pairs) {
        if (!StartAsyncRead(ap)) return false;
    }

    std::vector<HANDLE> waitHandles;
    waitHandles.reserve(pairs.size() * 2);
    auto rebuildHandles = [&]() {
        waitHandles.clear();
        for (auto& ap : pairs) {
            if (!ap.done) {
                waitHandles.push_back(ap.hReadEvent);
                waitHandles.push_back(ap.hWriteEvent);
            }
        }
    };

    rebuildHandles();
    size_t active = pairs.size();

    while (active > 0) {
        DWORD res = WaitForMultipleObjects((DWORD)waitHandles.size(), waitHandles.data(), FALSE, INFINITE);
        if (res == WAIT_FAILED) {
            std::wcerr << L"WaitForMultipleObjects failed: " << WErr(GetLastError()) << L"\n";
            return false;
        }
        // Scan each pair for completed I/O
        for (auto& ap : pairs) {
            if (ap.done) continue;

            // If read signaled, fetch result
            DWORD br = 0;
            BOOL okR = GetOverlappedResult(ap.hsrc, &ap.ovRead, &br, FALSE);
            if (okR) {
                ap.bytesRead = br;
                if (br == 0) {
                    // EOF reached for this pair
                    ap.done = true;
                    active--;
                    continue;
                }
                // Start write for this chunk
                if (!StartAsyncWrite(ap)) return false;
            }

            // If write signaled, fetch result and advance
            DWORD bw = 0;
            BOOL okW = GetOverlappedResult(ap.hdst, &ap.ovWrite, &bw, FALSE);
            if (okW) {
                ap.offset += bw;
                // Next read
                if (!StartAsyncRead(ap)) return false;
            }
        }
        rebuildHandles();
    }
    return true;
}

static void PrintUsage() {
    std::wcout << L"Usage:\n"
               << L"  win_io_lab.exe attrs <path>\n"
               << L"  win_io_lab.exe copy_c <src> <dst> [bufKB=1024]\n"
               << L"  win_io_lab.exe copy_winapi <src> <dst> [bufKB=1024]\n"
               << L"  win_io_lab.exe async <src1> <dst1> <src2> <dst2> ... [bufKB=1024]\n";
}

int wmain(int argc, wchar_t* argv[]) {
    if (argc < 3) { PrintUsage(); return 0; }

    std::wstring cmd = argv[1];
    if (cmd == L"attrs") {
        CmdAttributes(argv[2]);
        return 0;
    } else if (cmd == L"copy_c") {
        if (argc < 4) { PrintUsage(); return 1; }
        size_t bufKB = (argc >= 5) ? std::stoul(argv[4]) : 1024;
        double sec = 0.0;
        bool ok = CopyBufferedC(argv[2], argv[3], bufKB, sec);
        std::wcout << L"copy_c " << (ok ? L"OK" : L"FAIL") << L", time: " << std::fixed << std::setprecision(3) << sec << L" s\n";
        return ok ? 0 : 2;
    } else if (cmd == L"copy_winapi") {
        if (argc < 4) { PrintUsage(); return 1; }
        size_t bufKB = (argc >= 5) ? std::stoul(argv[4]) : 1024;
        double sec = 0.0;
        bool ok = CopyWinAPI(argv[2], argv[3], bufKB, sec);
        std::wcout << L"copy_winapi " << (ok ? L"OK" : L"FAIL") << L", time: " << std::fixed << std::setprecision(3) << sec << L" s\n";
        return ok ? 0 : 2;
    } else if (cmd == L"async") {
        // Parse pairs until last optional bufKB
        size_t lastArg = argc - 1;
        bool hasBuf = false;
        size_t bufKB = 1024;
        if ((argc - 2) % 2 == 1) {
            hasBuf = true;
            bufKB = std::stoul(argv[argc - 1]);
            lastArg = argc - 2;
        }
        size_t numArgs = lastArg - 2 + 1;
        if (numArgs < 2 || numArgs % 2 != 0) { PrintUsage(); return 1; }

        std::vector<AsyncPair> pairs;
        for (size_t i = 2; i <= lastArg; i += 2) {
            AsyncPair ap;
            if (!SetupAsyncPair(argv[i], argv[i + 1], bufKB, ap)) {
                for (auto& p : pairs) CleanupAsyncPair(p);
                return 2;
            }
            pairs.push_back(std::move(ap));
        }

        double t0 = NowPerf();
        bool ok = ProcessAsyncPairs(pairs);
        double t1 = NowPerf();

        for (auto& p : pairs) CleanupAsyncPair(p);

        std::wcout << L"async " << (ok ? L"OK" : L"FAIL") << L", time: " << std::fixed << std::setprecision(3) << (t1 - t0) << L" s\n";
        return ok ? 0 : 2;
    } else {
        PrintUsage();
        return 1;
    }
}
