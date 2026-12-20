/*
 * passarch-jobwrap.exe — Minimal Win32 Job Object supervisor for Passarch.
 *
 * Guarantees zero orphan MCP server processes on Windows even when the parent
 * wrapper or MCP client is forcefully killed via TerminateProcess:
 *   1. Creates a Win32 Job Object with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE.
 *   2. Spawns the target command suspended, assigns it to the Job, then resumes it
 *      (inheriting stdin/stdout/stderr transparently for stdio JSON-RPC).
 *   3. Simultaneously waits on BOTH the child process AND the parent wrapper PID
 *      (passed via PASSARCH_PARENT_PID env var).
 *   4. The instant the parent wrapper dies (by exit OR TerminateProcess), this
 *      supervisor exits, closing the Job handle so the Windows kernel atomically
 *      terminates the entire descendant process tree (including npx/cmd grandchildren).
 *
 * License: Apache-2.0 (PassForAI Foundation)
 */

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdlib.h>

static wchar_t* find_after_separator(wchar_t* cmdline) {
    /* Locate the first ` -- ` delimiter outside quotes */
    int in_quotes = 0;
    for (wchar_t* p = cmdline; *p != L'\0'; p++) {
        if (*p == L'"') {
            in_quotes = !in_quotes;
        } else if (!in_quotes && p[0] == L' ' && p[1] == L'-' && p[2] == L'-' && (p[3] == L' ' || p[3] == L'\t')) {
            wchar_t* target = p + 4;
            while (*target == L' ' || *target == L'\t') target++;
            return target;
        }
    }
    return NULL;
}

int wmain(void) {
    int rc = 0;
    wchar_t* mutable_cmd = NULL;
    HANDLE hParent = NULL;
    HANDLE hJob = NULL;
    PROCESS_INFORMATION pi;
    ZeroMemory(&pi, sizeof(pi));

    wchar_t* full_cmd = GetCommandLineW();
    wchar_t* child_cmd = find_after_separator(full_cmd);
    if (!child_cmd || *child_cmd == L'\0') {
        const char msg[] = "Usage: passarch-jobwrap.exe -- <command> [args...]\r\n";
        DWORD written = 0;
        WriteFile(GetStdHandle(STD_ERROR_HANDLE), msg, sizeof(msg) - 1, &written, NULL);
        rc = 2;
        goto cleanup;
    }

    /* Duplicate mutable buffer because CreateProcessW may modify lpCommandLine */
    size_t len = wcslen(child_cmd);
    mutable_cmd = (wchar_t*)HeapAlloc(GetProcessHeap(), 0, (len + 1) * sizeof(wchar_t));
    if (!mutable_cmd) {
        rc = 3;
        goto cleanup;
    }
    memcpy(mutable_cmd, child_cmd, (len + 1) * sizeof(wchar_t));

    /* Optional parent PID watcher for TerminateProcess resilience */
    wchar_t pid_buf[32];
    DWORD pid_len = GetEnvironmentVariableW(L"PASSARCH_PARENT_PID", pid_buf, 32);
    if (pid_len > 0 && pid_len < 32) {
        DWORD parent_pid = (DWORD)_wtoi(pid_buf);
        if (parent_pid > 0) {
            hParent = OpenProcess(SYNCHRONIZE, FALSE, parent_pid);
        }
    }

    /* Create Job Object with KILL_ON_JOB_CLOSE */
    hJob = CreateJobObjectW(NULL, NULL);
    if (!hJob) {
        rc = 4;
        goto cleanup;
    }

    JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli;
    ZeroMemory(&jeli, sizeof(jeli));
    jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!SetInformationJobObject(hJob, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli))) {
        rc = 5;
        goto cleanup;
    }

    STARTUPINFOW si;
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    si.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);

    DWORD flags = CREATE_SUSPENDED | CREATE_BREAKAWAY_FROM_JOB;
    BOOL ok = CreateProcessW(NULL, mutable_cmd, NULL, NULL, TRUE, flags, NULL, NULL, &si, &pi);
    if (!ok) {
        /* Fallback without BREAKAWAY if caller is in a nested job without breakaway permission (Win8+ supports nested jobs) */
        ok = CreateProcessW(NULL, mutable_cmd, NULL, NULL, TRUE, CREATE_SUSPENDED, NULL, NULL, &si, &pi);
    }
    if (!ok) {
        rc = 6;
        goto cleanup;
    }

    if (!AssignProcessToJobObject(hJob, pi.hProcess)) {
        TerminateProcess(pi.hProcess, 7);
        rc = 7;
        goto cleanup;
    }

    if (ResumeThread(pi.hThread) == (DWORD)-1) {
        TerminateJobObject(hJob, 8);
        rc = 8;
        goto cleanup;
    }
    CloseHandle(pi.hThread);
    pi.hThread = NULL;

    HANDLE handles[2];
    DWORD count = 0;
    handles[count++] = pi.hProcess;
    if (hParent) handles[count++] = hParent;

    DWORD wait_res = WaitForMultipleObjects(count, handles, FALSE, INFINITE);
    DWORD exit_code = 0;

    if (wait_res == WAIT_OBJECT_0) {
        /* Child exited normally */
        if (GetExitCodeProcess(pi.hProcess, &exit_code)) {
            rc = (int)exit_code;
        } else {
            rc = 9;
        }
    } else if (wait_res == WAIT_OBJECT_0 + 1) {
        /* Parent wrapper died (including TerminateProcess); kill entire job tree atomically */
        TerminateJobObject(hJob, 137);
        rc = 137;
    } else {
        TerminateJobObject(hJob, 10);
        rc = 10;
    }

cleanup:
    if (pi.hThread) CloseHandle(pi.hThread);
    if (pi.hProcess) CloseHandle(pi.hProcess);
    if (hJob) CloseHandle(hJob);
    if (hParent) CloseHandle(hParent);
    if (mutable_cmd) HeapFree(GetProcessHeap(), 0, mutable_cmd);
    return rc;
}
