// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

// Small C consumer smoke test for the public Hyper-V adapter ABI. It loads
// the adapter the way a host does; run it beside the DLL.

#include "openvmm_hyperv_abi.h"

#include <stddef.h>
#include <stdio.h>

#define CHECK(condition)                                                    \
    do {                                                                    \
        if (!(condition)) {                                                 \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
            return 1;                                                       \
        }                                                                   \
    } while (0)

// The header's layout must match the adapter's Rust definitions, which
// `src/abi/tests.rs` checks against the same values.
#if defined(_WIN64)
C_ASSERT(sizeof(OpenVmmHyperVVmState) == 4);
C_ASSERT(sizeof(OpenVmmHyperVSerialPipeMode) == 4);
C_ASSERT(sizeof(OpenVmmHyperVGuestPowerOp) == 4);

C_ASSERT(sizeof(OpenVmmHyperVEvent) == 24);
C_ASSERT(offsetof(OpenVmmHyperVEvent, sequence) == 8);
C_ASSERT(offsetof(OpenVmmHyperVEvent, exitCode) == 16);
C_ASSERT(offsetof(OpenVmmHyperVEvent, hasExitCode) == 20);
C_ASSERT(offsetof(OpenVmmHyperVEvent, reserved) == 21);

C_ASSERT(sizeof(OpenVmmHyperVHostParams) == 40);
C_ASSERT(offsetof(OpenVmmHyperVHostParams, traceProviderId) == 4);
C_ASSERT(offsetof(OpenVmmHyperVHostParams, reserved) == 20);
C_ASSERT(offsetof(OpenVmmHyperVHostParams, traceProviderName) == 24);
C_ASSERT(offsetof(OpenVmmHyperVHostParams, traceKeyword) == 32);

C_ASSERT(sizeof(OpenVmmHyperVCreateParams) == 80);
C_ASSERT(offsetof(OpenVmmHyperVCreateParams, vmId) == 8);
C_ASSERT(offsetof(OpenVmmHyperVCreateParams, logDirectory) == 32);
C_ASSERT(offsetof(OpenVmmHyperVCreateParams, vmConfigJsonBytes) == 48);
C_ASSERT(offsetof(OpenVmmHyperVCreateParams, com1PipeMode) == 52);
C_ASSERT(offsetof(OpenVmmHyperVCreateParams, reserved) == 53);
C_ASSERT(offsetof(OpenVmmHyperVCreateParams, workerProcessToken) == 56);
C_ASSERT(offsetof(OpenVmmHyperVCreateParams, onEventContext) == 72);

C_ASSERT(sizeof(OpenVmmHyperVWorkerApiV1) == 128);
C_ASSERT(offsetof(OpenVmmHyperVWorkerApiV1, getProcessId) == 32);
C_ASSERT(offsetof(OpenVmmHyperVWorkerApiV1, guestShutdown) == 72);
C_ASSERT(offsetof(OpenVmmHyperVWorkerApiV1, queryState) == 96);
C_ASSERT(offsetof(OpenVmmHyperVWorkerApiV1, reservedModify) == 120);

C_ASSERT(sizeof(OpenVmmHyperVApiV1) == 160);
C_ASSERT(offsetof(OpenVmmHyperVApiV1, createContext) == 8);
C_ASSERT(offsetof(OpenVmmHyperVApiV1, createWorker) == 24);
C_ASSERT(offsetof(OpenVmmHyperVApiV1, worker) == 32);
#endif

// {f3031e4b-2be6-493e-8175-3e2c1ec085b1}: an example ETW provider. A real host
// passes its own provider.
static const GUID ExampleProviderId = {
    0xf3031e4b, 0x2be6, 0x493e,
    {0x81, 0x75, 0x3e, 0x2c, 0x1e, 0xc0, 0x85, 0xb1}};

// Closes `context`, waiting for its runtime threads to exit. Call this only
// after every worker's `destroy` completion has run. Any result other than
// S_OK, such as HRESULT_FROM_WIN32(ERROR_BUSY), is a host ordering error.
static HRESULT CloseContextAndWait(
    const OpenVmmHyperVApiV1* api, OpenVmmHyperVContext* context) {
    for (;;) {
        HANDLE waitHandle = NULL;
        HRESULT hr = api->closeContext(context, &waitHandle);
        if (hr != E_PENDING) {
            return hr;
        }
        if (WaitForSingleObject(waitHandle, INFINITE) != WAIT_OBJECT_0) {
            hr = HRESULT_FROM_WIN32(GetLastError());
            CloseHandle(waitHandle);
            return hr;
        }
        CloseHandle(waitHandle);
    }
}

int main(void) {
    HMODULE module = NULL;
    OpenVmmHyperVGetApiFn getApi = NULL;
    OpenVmmHyperVApiV1 api = {0};
    OpenVmmHyperVHostParams host = {0};
    OpenVmmHyperVContext* context = NULL;
    OpenVmmHyperVCreateParams params = {0};
    OpenVmmHyperVWorker* worker = NULL;

    module = LoadLibraryExW(
        L"openvmm_hyperv_adapter.dll",
        NULL,
        LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
    CHECK(module != NULL);
    getApi = (OpenVmmHyperVGetApiFn)GetProcAddress(
        module, OPENVMM_HYPERV_GET_API_EXPORT_NAME);
    CHECK(getApi != NULL);

    CHECK(getApi(OPENVMM_HYPERV_ABI_VERSION_1, NULL) == E_POINTER);

    api.structSize = (uint32_t)sizeof(api);
    CHECK(getApi(OPENVMM_HYPERV_ABI_VERSION_1 + 1, &api) == E_NOINTERFACE);

    api.structSize = (uint32_t)(sizeof(api) - sizeof(void*));
    CHECK(getApi(OPENVMM_HYPERV_ABI_VERSION_1, &api) == E_INVALIDARG);

    api.structSize = (uint32_t)sizeof(api);
    CHECK(getApi(OPENVMM_HYPERV_ABI_VERSION_1, &api) == S_OK);
    CHECK(api.structSize == sizeof(api));
    CHECK(api.abiVersion == OPENVMM_HYPERV_ABI_VERSION_1);
    CHECK(api.createContext != NULL);
    CHECK(api.closeContext != NULL);
    CHECK(api.createWorker != NULL);
    CHECK(api.worker.initialize != NULL);
    CHECK(api.worker.destroy != NULL);
    CHECK(api.worker.duplicateProcessHandle != NULL);
    CHECK(api.worker.duplicateJobHandle != NULL);
    CHECK(api.worker.getProcessId != NULL);
    CHECK(api.worker.start != NULL);
    CHECK(api.worker.pause != NULL);
    CHECK(api.worker.resume != NULL);
    CHECK(api.worker.shutdown != NULL);
    CHECK(api.worker.guestShutdown != NULL);
    CHECK(api.worker.powerOff != NULL);
    CHECK(api.worker.cancel != NULL);
    CHECK(api.worker.queryState != NULL);
    CHECK(api.worker.reservedDetach == NULL);
    CHECK(api.worker.reservedAttach == NULL);
    CHECK(api.worker.reservedModify == NULL);

    host.structSize = (uint32_t)sizeof(host);
    host.traceProviderId = ExampleProviderId;
    host.traceProviderName = "OpenVmm.HyperVAdapter.Example";
    host.traceKeyword = 0x1;
    CHECK(api.createContext(&host, NULL) == E_POINTER);

    context = (OpenVmmHyperVContext*)(uintptr_t)1;
    CHECK(api.createContext(NULL, &context) == E_POINTER);
    CHECK(context == NULL);

    CHECK(api.createContext(&host, &context) == S_OK);
    CHECK(context != NULL);

    params.structSize = (uint32_t)sizeof(params);
    params.vmConfigJson = "{}";
    params.vmConfigJsonBytes = 2;
    params.com1PipeMode = (uint8_t)OpenVmmHyperVSerialPipeMode_Auto;
    CHECK(api.createWorker(context, &params, NULL) == E_POINTER);

    worker = (OpenVmmHyperVWorker*)(uintptr_t)1;
    CHECK(api.createWorker(NULL, &params, &worker) == E_POINTER);
    CHECK(worker == NULL);

    worker = (OpenVmmHyperVWorker*)(uintptr_t)1;
    CHECK(api.createWorker(context, &params, &worker) == E_INVALIDARG);
    CHECK(worker == NULL);

    // Unload only after every context is closed. This context never had a
    // worker, so the first call succeeds; with workers, destroy each one and
    // wait for its completion before closing.
    CHECK(api.closeContext(context, NULL) == E_POINTER);
    CHECK(CloseContextAndWait(&api, context) == S_OK);
    CHECK(FreeLibrary(module));

    return 0;
}
