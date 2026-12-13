#include "..\common\bkaes_sample.h"

namespace {
thread_local LONG g_TimerCount = 0;
BOOL CALLBACK ImageEnumCallback(HWND, LPARAM context) {
  auto *count = reinterpret_cast<volatile LONG *>(context);
  InterlockedIncrement(count);
  return TRUE;
}
void CALLBACK ImageTimerCallback(HWND, UINT, UINT_PTR, DWORD) {
  ++g_TimerCount;
}
} // namespace

int RunGuiCallbackImageControl() {
  volatile LONG enumCount = 0;
  g_TimerCount = 0;
  HWND window = CreateWindowExW(0, L"STATIC", L"GUI callback control",
                                WS_OVERLAPPED, 0, 0, 32, 32, nullptr, nullptr,
                                GetModuleHandleW(nullptr), nullptr);
  if (window == nullptr)
    return 1;
  HWND child =
      CreateWindowExW(0, L"STATIC", L"child", WS_CHILD | WS_VISIBLE, 0, 0, 16,
                      16, window, nullptr, GetModuleHandleW(nullptr), nullptr);
  if (child == nullptr) {
    DestroyWindow(window);
    return 1;
  }
  const BOOL parentOk =
      EnumWindows(ImageEnumCallback, reinterpret_cast<LPARAM>(&enumCount));
  const LONG parentCount = enumCount;
  const BOOL childOk = EnumChildWindows(window, ImageEnumCallback,
                                        reinterpret_cast<LPARAM>(&enumCount));
  HWND found = FindWindowW(L"STATIC", L"GUI callback control");
  const UINT_PTR timer = SetTimer(window, 1, 10, ImageTimerCallback);
  if (timer != 0) {
    const ULONGLONG deadline = GetTickCount64() + 1000;
    MSG message = {};
    while (g_TimerCount == 0 && GetTickCount64() < deadline) {
      while (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) {
        TranslateMessage(&message);
        DispatchMessageW(&message);
      }
      Sleep(10);
    }
    KillTimer(window, timer);
  }
  BkaesPrint("[INFO] image-backed GUI callbacks enum=%ld timer=%ld\n",
             enumCount, g_TimerCount);
  BkaesSettleTelemetry(2000);
  DestroyWindow(window);
  return parentOk && parentCount > 0 && childOk && enumCount > parentCount &&
                 found == window && timer != 0 && g_TimerCount > 0
             ? 0
             : 1;
}
