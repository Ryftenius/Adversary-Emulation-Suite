#include "..\common\bkaes_sample.h"

#if defined(_M_X64)
namespace {
using CreateNameFn = NTSTATUS(NTAPI *)(ULONGLONG *, ULONG, ULONG, BOOLEAN,
                                       const void *, ULONG,
                                       PSECURITY_DESCRIPTOR);
using DeleteNameFn = NTSTATUS(NTAPI *)(const ULONGLONG *);
using UpdateStateFn = NTSTATUS(NTAPI *)(const ULONGLONG *, const void *, ULONG,
                                        const void *, const void *, ULONG,
                                        LONG);
using SubscribeFn = NTSTATUS(NTAPI *)(void **, ULONGLONG, ULONG, void *, void *,
                                      const void *, ULONG, ULONG);
using UnsubscribeFn = NTSTATUS(NTAPI *)(void *);
struct SharedState {
  ULONGLONG stateName;
  ULONG ready;
  LONG callbackCount;
  LONG normalCount;
  void *subscription;
  void *originalCallback;
  void *remoteCounter;
  NTSTATUS childStatus;
};
NTSTATUS NTAPI OriginalCallback(ULONGLONG, ULONG, void *, void *context, void *,
                                ULONG) {
  if (context != nullptr)
    InterlockedIncrement(static_cast<volatile LONG *>(context));
  return 0;
}
template <typename T> T Resolve(HMODULE ntdll, const char *name) {
  return reinterpret_cast<T>(GetProcAddress(ntdll, name));
}
} // namespace
#endif

int RunWnfRemoteCallbackChild(const wchar_t *mappingName) {
#if !defined(_M_X64)
  (void)mappingName;
  return 2;
#else
  HANDLE mapping = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, mappingName);
  if (mapping == nullptr)
    return 1;
  wchar_t readyName[128] = {};
  if (swprintf_s(readyName, L"%ls-ready", mappingName) <= 0) {
    CloseHandle(mapping);
    return 1;
  }
  HANDLE readyEvent = OpenEventW(EVENT_MODIFY_STATE, FALSE, readyName);
  if (readyEvent == nullptr) {
    CloseHandle(mapping);
    return 1;
  }
  auto *shared = static_cast<SharedState *>(
      MapViewOfFile(mapping, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(SharedState)));
  if (shared == nullptr) {
    CloseHandle(readyEvent);
    CloseHandle(mapping);
    return 1;
  }
  HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
  auto subscribe =
      Resolve<SubscribeFn>(ntdll, "RtlSubscribeWnfStateChangeNotification");
  auto unsubscribe =
      Resolve<UnsubscribeFn>(ntdll, "RtlUnsubscribeWnfStateChangeNotification");
  void *subscription = nullptr;
  NTSTATUS status = subscribe
                        ? subscribe(&subscription, shared->stateName, 0,
                                    reinterpret_cast<void *>(&OriginalCallback),
                                    &shared->normalCount, nullptr, 0, 0)
                        : static_cast<NTSTATUS>(0xC0000002);
  shared->subscription = subscription;
  shared->originalCallback = reinterpret_cast<void *>(&OriginalCallback);
  shared->remoteCounter = &shared->callbackCount;
  shared->childStatus = status;
  InterlockedExchange(reinterpret_cast<volatile LONG *>(&shared->ready), 1);
  SetEvent(readyEvent);
  CloseHandle(readyEvent);
  if (status >= 0)
    Sleep(16000);
  if (subscription != nullptr && unsubscribe != nullptr)
    unsubscribe(subscription);
  UnmapViewOfFile(shared);
  CloseHandle(mapping);
  return status >= 0 ? 0 : 1;
#endif
}

int RunWnfRemoteCallback(bool patchEnabled) {
#if !defined(_M_X64)
  BkaesPrint("[SKIP] WNF remote callback is x64-only\n");
  return 2;
#else
  HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
  auto createName = Resolve<CreateNameFn>(ntdll, "NtCreateWnfStateName");
  auto deleteName = Resolve<DeleteNameFn>(ntdll, "NtDeleteWnfStateName");
  auto updateState = Resolve<UpdateStateFn>(ntdll, "NtUpdateWnfStateData");
  if (!createName || !deleteName || !updateState)
    return 1;
  SECURITY_DESCRIPTOR sd = {};
  HANDLE token = nullptr;
  DWORD daclBytes = 0;
  alignas(TOKEN_DEFAULT_DACL) BYTE daclBuffer[4096] = {};
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
    return 1;
  GetTokenInformation(token, TokenDefaultDacl, nullptr, 0, &daclBytes);
  const bool daclReady =
      daclBytes > 0 && daclBytes <= sizeof(daclBuffer) &&
      GetTokenInformation(token, TokenDefaultDacl, daclBuffer,
                          sizeof(daclBuffer), &daclBytes);
  CloseHandle(token);
  if (!daclReady)
    return 1;
  auto *defaultDacl = reinterpret_cast<TOKEN_DEFAULT_DACL *>(daclBuffer);
  if (defaultDacl->DefaultDacl == nullptr ||
      !InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION) ||
      !SetSecurityDescriptorDacl(&sd, TRUE, defaultDacl->DefaultDacl, FALSE))
    return 1;
  ULONGLONG stateName = 0;
  NTSTATUS status = createName(&stateName, 3, 1, FALSE, nullptr, 64, &sd);
  if (status < 0) {
    BkaesPrint("[FAIL] NtCreateWnfStateName status=0x%08X\n", (unsigned)status);
    return 1;
  }
  wchar_t mappingName[96] = {};
  swprintf_s(mappingName, L"Local\\BKAES-WNF-%lu", GetCurrentProcessId());
  wchar_t readyName[128] = {};
  if (swprintf_s(readyName, L"%ls-ready", mappingName) <= 0) {
    deleteName(&stateName);
    return 1;
  }
  HANDLE readyEvent = CreateEventW(nullptr, TRUE, FALSE, readyName);
  if (readyEvent == nullptr || GetLastError() == ERROR_ALREADY_EXISTS) {
    if (readyEvent)
      CloseHandle(readyEvent);
    deleteName(&stateName);
    return 1;
  }
  HANDLE mapping =
      CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0,
                         sizeof(SharedState), mappingName);
  SharedState *shared =
      mapping ? static_cast<SharedState *>(MapViewOfFile(
                    mapping, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(SharedState)))
              : nullptr;
  if (!shared) {
    if (mapping)
      CloseHandle(mapping);
    CloseHandle(readyEvent);
    deleteName(&stateName);
    return 1;
  }
  shared->stateName = stateName;
  wchar_t self[MAX_PATH] = {};
  wchar_t command[MAX_PATH + 160] = {};
  PROCESS_INFORMATION child = {};
  STARTUPINFOW startup = {sizeof(startup)};
  bool success = false;
  void *remote = nullptr;
  void *callbackSlot = nullptr;
  void *original = nullptr;
  bool patched = false;
  bool patchAttempted = false;
  bool slotRead = false;
  SIZE_T slotOffset = SIZE_MAX;
  if (GetModuleFileNameW(nullptr, self, MAX_PATH) &&
      swprintf_s(command, L"\"%ls\" --wnf-child \"%ls\"", self, mappingName) >
          0 &&
      CreateProcessW(self, command, nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                     nullptr, nullptr, &startup, &child)) {
    const DWORD readyWait = WaitForSingleObject(readyEvent, 15000);
    if (readyWait == WAIT_OBJECT_0 && shared->ready &&
        shared->childStatus >= 0 && shared->subscription) {
      if (!patchEnabled) {
        const LONG baseline = shared->normalCount;
        const BYTE marker = 1;
        status =
            updateState(&stateName, &marker, 1, nullptr, nullptr, 0, FALSE);
        for (int i = 0; i < 500 && shared->normalCount <= baseline; ++i)
          Sleep(10);
        success = status >= 0 && shared->normalCount > baseline &&
                  shared->callbackCount == 0;
      }
      if (patchEnabled) {
        SIZE_T done = 0;
        BYTE subscriptionBytes[0x100] = {};
        slotRead = ReadProcessMemory(child.hProcess, shared->subscription,
                                     subscriptionBytes,
                                     sizeof(subscriptionBytes), &done) &&
                   done == sizeof(subscriptionBytes);
        if (slotRead) {
          SIZE_T matches = 0;
          for (SIZE_T offset = 0; offset + sizeof(void *) <= done;
               offset += sizeof(void *)) {
            void *value = nullptr;
            memcpy(&value, subscriptionBytes + offset, sizeof(value));
            if (value == shared->originalCallback) {
              slotOffset = offset;
              ++matches;
            }
          }
          if (matches != 1)
            slotOffset = SIZE_MAX;
        }
        if (slotOffset != SIZE_MAX) {
          callbackSlot = static_cast<BYTE *>(shared->subscription) + slotOffset;
          original = shared->originalCallback;
          BYTE body[] = {0x48, 0xB8, 0,    0,    0,    0,    0,    0,
                         0,    0,    0xF0, 0xFF, 0x00, 0x31, 0xC0, 0xC3};
          memcpy(body + 2, &shared->remoteCounter, sizeof(void *));
          remote = VirtualAllocEx(child.hProcess, nullptr, 0x1000,
                                  MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
          DWORD oldProtect = 0;
          if (remote &&
              WriteProcessMemory(child.hProcess, remote, body, sizeof(body),
                                 &done) &&
              done == sizeof(body) &&
              VirtualProtectEx(child.hProcess, remote, 0x1000,
                               PAGE_EXECUTE_READ, &oldProtect)) {
            patchAttempted = true;
            patched = WriteProcessMemory(child.hProcess, callbackSlot, &remote,
                                         sizeof(remote), &done) &&
                      done == sizeof(remote);
            if (patched) {
              const BYTE marker = 1;
              status = updateState(&stateName, &marker, 1, nullptr, nullptr, 0,
                                   FALSE);
              for (int i = 0; i < 500 && shared->callbackCount == 0; ++i)
                Sleep(10);
              success = status >= 0 && shared->callbackCount > 0;
            }
          }
        }
      }
    }
    if (patchAttempted) {
      SIZE_T done = 0;
      bool restored = WriteProcessMemory(child.hProcess, callbackSlot,
                                         &original, sizeof(original), &done) &&
                      done == sizeof(original);
      success = success && restored;
      Sleep(100);
    }
    BkaesPrint(
        "[INFO] WNF patchEnabled=%u childPid=%lu ready=%lu childStatus=0x%08X "
        "subscription=%p slotRead=%u slotOffset=%zu observed=%p expected=%p "
        "patched=%u updateStatus=0x%08X callbackCount=%ld normalCount=%ld\n",
        patchEnabled ? 1u : 0u, child.dwProcessId, shared->ready,
        (unsigned)shared->childStatus, shared->subscription, slotRead ? 1u : 0u,
        slotOffset, original, shared->originalCallback, patched ? 1u : 0u,
        (unsigned)status, shared->callbackCount, shared->normalCount);
    BkaesSettleTelemetry(1500);
    // Keep the code page mapped until the controlled child exits. A WNF
    // dispatch thread may still be returning from the callback.
    const DWORD childWait = WaitForSingleObject(child.hProcess, 17000);
    BkaesCleanupProcess(&child, childWait != WAIT_OBJECT_0);
  }
  UnmapViewOfFile(shared);
  CloseHandle(mapping);
  CloseHandle(readyEvent);
  const NTSTATUS deleteStatus = deleteName(&stateName);
  if (deleteStatus < 0) {
    BkaesPrint("[FAIL] NtDeleteWnfStateName status=0x%08X\n",
               (unsigned)deleteStatus);
  }
  return success && deleteStatus >= 0 ? 0 : 1;
#endif
}
