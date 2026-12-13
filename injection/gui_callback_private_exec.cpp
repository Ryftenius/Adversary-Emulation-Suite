#include "..\common\bkaes_sample.h"

// A private executable page used as a GUI callback. It returns TRUE so
// enumeration continues. The payload is inert and contains no process access.
int RunGuiCallbackPrivateExec() {
#if !defined(_M_X64)
  BkaesPrint("[SKIP] GUI callback private execution is x64-only\n");
  return 2;
#else
  volatile LONG callbackCount = 0;
  BYTE body[] = {0x48, 0xB8, 0,    0,    0,    0,    0,    0,    0,   0,
                 0xF0, 0xFF, 0x00, 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3};
  const void *counterAddress = (const void *)&callbackCount;
  memcpy(body + 2, &counterAddress, sizeof(counterAddress));
  BYTE *region = (BYTE *)VirtualAlloc(nullptr, 0x1000, MEM_RESERVE | MEM_COMMIT,
                                      PAGE_READWRITE);
  if (region == nullptr)
    return 1;
  memcpy(region, body, sizeof(body));
  DWORD oldProtect = 0;
  if (!VirtualProtect(region, 0x1000, PAGE_EXECUTE_READ, &oldProtect)) {
    VirtualFree(region, 0, MEM_RELEASE);
    return 1;
  }
  FlushInstructionCache(GetCurrentProcess(), region, sizeof(body));
  HWND window = CreateWindowExW(0, L"STATIC", L"GUI callback target",
                                WS_OVERLAPPED, 0, 0, 32, 32, nullptr, nullptr,
                                GetModuleHandleW(nullptr), nullptr);
  if (window == nullptr) {
    VirtualFree(region, 0, MEM_RELEASE);
    return 1;
  }
  HWND child =
      CreateWindowExW(0, L"STATIC", L"child", WS_CHILD | WS_VISIBLE, 0, 0, 16,
                      16, window, nullptr, GetModuleHandleW(nullptr), nullptr);
  if (child == nullptr) {
    DestroyWindow(window);
    VirtualFree(region, 0, MEM_RELEASE);
    return 1;
  }
  auto callback = reinterpret_cast<WNDENUMPROC>(region);
  SetLastError(ERROR_SUCCESS);
  BOOL parentOk = EnumWindows(callback, 0);
  DWORD parentError = GetLastError();
  LONG parentCount = callbackCount;
  SetLastError(ERROR_SUCCESS);
  BOOL childOk = EnumChildWindows(window, callback, 0);
  DWORD childError = GetLastError();
  LONG childCount = callbackCount;
  HWND found = FindWindowW(L"STATIC", L"GUI callback target");
  UINT_PTR timer = SetTimer(window, 1, 10, reinterpret_cast<TIMERPROC>(region));
  if (timer) {
    const ULONGLONG deadline = GetTickCount64() + 1000;
    MSG message = {};
    while (callbackCount <= childCount && GetTickCount64() < deadline) {
      while (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) {
        TranslateMessage(&message);
        DispatchMessageW(&message);
      }
      Sleep(10);
    }
    KillTimer(window, timer);
  }
  BkaesPrint("[INFO] GUI private callback region=%p count=%ld "
             "EnumWindows=%d err=%lu EnumChildWindows=%d err=%lu "
             "FindWindow=%p SetTimer=%p\n",
             region, callbackCount, parentOk, parentError, childOk, childError,
             found, (void *)timer);
  BkaesSettleTelemetry(2000);
  DestroyWindow(window);
  VirtualFree(region, 0, MEM_RELEASE);
  return parentOk && parentCount > 0 && childOk && childCount > parentCount &&
                 found == window && timer && callbackCount > childCount
             ? 0
             : 1;
#endif
}
