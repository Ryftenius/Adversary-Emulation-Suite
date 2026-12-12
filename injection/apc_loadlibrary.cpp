#include "..\common\bkaes_sample.h"

// A queued APC is only the staging step. Under full instrumentation the child
// can spend several seconds in loader setup and child-hook publication. Keep
// the child alive long enough to observe actual DLL loading before cleanup.
static bool WaitForChildPlugin(DWORD pid, HANDLE process,
                               const wchar_t *moduleName) {
  const ULONGLONG started = GetTickCount64();
  while (GetTickCount64() - started < 30000) {
    if (WaitForSingleObject(process, 0) == WAIT_OBJECT_0)
      return false;
    HANDLE snapshot =
        CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snapshot != INVALID_HANDLE_VALUE) {
      MODULEENTRY32W module = {};
      module.dwSize = sizeof(module);
      BOOL found = Module32FirstW(snapshot, &module);
      while (found) {
        if (_wcsicmp(module.szModule, moduleName) == 0) {
          CloseHandle(snapshot);
          return true;
        }
        found = Module32NextW(snapshot, &module);
      }
      CloseHandle(snapshot);
    }
    Sleep(250);
  }
  return false;
}

int RunRemoteApcLoadLibrary() {
  PROCESS_INFORMATION child;
  HANDLE process = nullptr;
  PVOID remotePath = nullptr;
  std::wstring dllPath =
      BkaesJoinPath(BkaesSelfDirectory(), L"bb_unsigned_plugin.dll");
  SIZE_T pathBytes = (dllPath.size() + 1) * sizeof(wchar_t);
  SIZE_T written = 0;
  auto loadLibraryW = (PAPCFUNC)GetProcAddress(
      GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW");
  DWORD queued = 0;

  if (loadLibraryW == nullptr ||
      !BkaesLaunchSelfChild(&child, CREATE_SUSPENDED | CREATE_NO_WINDOW,
                            true)) {
    return 1;
  }

  process = OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_WRITE |
                            PROCESS_VM_READ | PROCESS_QUERY_INFORMATION,
                        FALSE, child.dwProcessId);
  if (process != nullptr) {
    remotePath = VirtualAllocEx(process, nullptr, pathBytes,
                                MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
  }
  if (remotePath != nullptr &&
      WriteProcessMemory(process, remotePath, dllPath.c_str(), pathBytes,
                         &written) &&
      written == pathBytes) {
    queued = QueueUserAPC(loadLibraryW, child.hThread, (ULONG_PTR)remotePath);
  }

  ResumeThread(child.hThread);
  const bool loaded =
      queued != 0 && WaitForChildPlugin(child.dwProcessId, child.hProcess,
                                        L"bb_unsigned_plugin.dll");
  BkaesSettleTelemetry();
  BkaesPrint(
      "[%s] APC LoadLibrary targetPid=%lu dll=%ls queued=%lu loaded=%d\n",
      loaded ? "OK" : "FAIL", child.dwProcessId, dllPath.c_str(), queued,
      loaded);
  if (remotePath != nullptr) {
    VirtualFreeEx(process, remotePath, 0, MEM_RELEASE);
  }
  if (process != nullptr) {
    CloseHandle(process);
  }
  BkaesCleanupProcess(&child);
  return loaded ? 0 : 1;
}
