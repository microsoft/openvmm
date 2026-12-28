// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

// Canonical C/C++ header for the versioned C ABI exported by
// `openvmm_hyperv_adapter.dll` (`openvmm/openvmm_hyperv_adapter/src/abi.rs`).
//
// Consumers load the DLL dynamically via `LoadLibraryExW`, resolve
// `OpenVmmHyperVGetApi` with `GetProcAddress`, call it to get the function
// table, and then create a context with their ETW provider.

#pragma once

#include <stdint.h>
#include <windows.h>

#define OPENVMM_HYPERV_ABI_VERSION_1 1u
#define OPENVMM_HYPERV_GET_API_EXPORT_NAME "OpenVmmHyperVGetApi"

#ifdef __cplusplus
extern "C" {
#endif

// Adapter context returned by `createContext`. It holds the host's ETW
// provider and the runtime threads of the workers created from it.
typedef struct OpenVmmHyperVContext OpenVmmHyperVContext;
typedef struct OpenVmmHyperVWorker OpenVmmHyperVWorker;

// VM state reported by `queryState`.
typedef enum OpenVmmHyperVVmState {
    // No VM exists: `initialize` has not created it, or it was torn down.
    OpenVmmHyperVVmState_Uninitialized = 0,
    // The VM exists and its processors are stopped. `initialize` creates the
    // VM in this state.
    OpenVmmHyperVVmState_Paused = 1,
    // The VM's processors are running.
    OpenVmmHyperVVmState_Running = 2,
    // The guest halted, for example by powering off. The VM still exists
    // until it is torn down.
    OpenVmmHyperVVmState_Halted = 3,
} OpenVmmHyperVVmState;

// Named-pipe connection mode for COM1 and COM2, stored in
// `OpenVmmHyperVCreateParams.com1PipeMode`. Each port's mode is resolved
// separately.
typedef enum OpenVmmHyperVSerialPipeMode {
    // Match Hyper-V semantics: connect as a named-pipe client when the pipe
    // already exists; otherwise create the pipe server.
    OpenVmmHyperVSerialPipeMode_Auto = 0,
    // Always create the named pipe as a server (`FILE_CREATE`).
    OpenVmmHyperVSerialPipeMode_ServerOnly = 1,
    // Always connect as a client to an already-created named pipe server.
    OpenVmmHyperVSerialPipeMode_ClientOnly = 2,
} OpenVmmHyperVSerialPipeMode;

// Guest power operation invoked via the Hyper-V Shutdown Integration Component
// (`OpenVmmHyperVApiV1.worker.guestShutdown`).
typedef enum OpenVmmHyperVGuestPowerOp {
    OpenVmmHyperVGuestPowerOp_PowerOff = 1,
    OpenVmmHyperVGuestPowerOp_Reboot = 2,
    OpenVmmHyperVGuestPowerOp_Hibernate = 3,
} OpenVmmHyperVGuestPowerOp;

// Kind of an unsolicited worker event (`OpenVmmHyperVEvent.kind`).
typedef enum OpenVmmHyperVEventKind {
    // The guest halted on its own, or during a host-requested stop that failed.
    OpenVmmHyperVEventKind_GuestHalted = 1,
    // The `openvmm.exe` worker process exited. The adapter terminates it with
    // exit code 1067 (`ERROR_PROCESS_ABORTED`) when its VM fails.
    OpenVmmHyperVEventKind_WorkerExited = 2,
} OpenVmmHyperVEventKind;

typedef struct OpenVmmHyperVEvent {
    // Set by the adapter to `sizeof(OpenVmmHyperVEvent)`.
    uint32_t structSize;
    // `OpenVmmHyperVEventKind`.
    uint32_t kind;
    // Position in the worker's ordering of completions and events.
    uint64_t sequence;
    // Process exit code for `WorkerExited` when `hasExitCode != 0`.
    uint32_t exitCode;
    // Nonzero when `exitCode` is valid.
    uint8_t hasExitCode;
    // Reserved; zero.
    uint8_t reserved[3];
} OpenVmmHyperVEvent;

// Callbacks run on the worker's IOCP thread and can run concurrently for
// different workers. Implementations must be thread-safe and non-blocking,
// and must not call `closeContext` or unload the adapter. Pointer arguments
// are valid only for the duration of the call. If the worker's IOCP thread
// has died after an internal panic, a call that would invoke a callback
// instead invokes it with E_ABORT on the calling thread before returning, so
// a host must not hold a lock across an adapter call that its callback takes.

// Unsolicited worker events. Never runs after the worker's `worker.destroy`
// completion has been invoked.
typedef void(WINAPI* OpenVmmHyperVOnEventFn)(
    void* context,
    const OpenVmmHyperVEvent* event);

// Completion of an accepted asynchronous operation; invoked exactly once.
// `sequence` orders the completion against other completions and events of
// the same worker (0 on failure and for `worker.destroy`).
typedef void(WINAPI* OpenVmmHyperVOnCompleteFn)(
    void* context,
    uint64_t operationId,
    HRESULT result,
    uint64_t sequence);

// Completion of `queryState`; invoked exactly once. `state` is valid only
// when `result` succeeds.
typedef void(WINAPI* OpenVmmHyperVOnStateFn)(
    void* context,
    HRESULT result,
    OpenVmmHyperVVmState state);

typedef struct OpenVmmHyperVCreateParams {
    // Must equal `sizeof(OpenVmmHyperVCreateParams)`.
    uint32_t structSize;
    // Required NUL-terminated VM GUID string (without braces).
    PCWSTR vmId;
    // Required NUL-terminated path to `openvmm.exe`. The image must be signed
    // by Microsoft (see the README); otherwise `createWorker` fails with the
    // WinTrust `HRESULT`, such as `TRUST_E_NOSIGNATURE`.
    PCWSTR openVmmPath;
    // Required NUL-terminated absolute path to UEFI firmware (`MSVM.fd`).
    PCWSTR firmwarePath;
    // Required NUL-terminated absolute directory for logs and sockets. It
    // must not contain a comma. Each worker's TTRPC socket is created under
    // `run\<nonce>` in this directory, and the full socket path must fit the
    // Win32 `AF_UNIX` limit of 107 bytes, so keep this path short.
    PCWSTR logDirectory;
    // Required UTF-8 Windows HCS `Schema::ComputeSystem` JSON document
    // describing the VM topology, firmware/UEFI, storage, serial ports, and
    // network adapters. Must be non-null, nonempty, and <= 4 MiB.
    const char* vmConfigJson;
    uint32_t vmConfigJsonBytes;
    // `OpenVmmHyperVSerialPipeMode` (0 = Auto, 1 = ServerOnly, 2 = ClientOnly)
    // for COM1 and COM2. The name predates COM2 support.
    uint8_t com1PipeMode;
    // Must be zero.
    uint8_t reserved[3];
    // Optional Windows access token (e.g., Hyper-V's per-VM
    // `NT VIRTUAL MACHINE\<VM-GUID>` WpToken) used to launch `openvmm.exe`
    // via `CreateProcessAsUserW`. When NULL, inherits the caller's token.
    HANDLE workerProcessToken;
    // Optional callback for unsolicited worker events.
    OpenVmmHyperVOnEventFn onEvent;
    void* onEventContext;
} OpenVmmHyperVCreateParams;

// Asynchronous operation without extra arguments. On success writes the
// operation ID (usable with `cancel`) before the completion can run.
typedef HRESULT(WINAPI* OpenVmmHyperVOpFn)(
    OpenVmmHyperVWorker* worker,
    OpenVmmHyperVOnCompleteFn onComplete,
    void* context,
    uint64_t* operationId);

// Host information passed to `createContext`. The adapter writes the
// context's TraceLogging events to the host's ETW provider.
typedef struct OpenVmmHyperVHostParams {
    // Must equal `sizeof(OpenVmmHyperVHostParams)`.
    uint32_t structSize;
    // Required nonzero GUID of the host's ETW provider.
    GUID traceProviderId;
    // Must be zero.
    uint32_t reserved;
    // Required UTF-8 NUL-terminated name of the host's ETW provider, at most
    // 32,767 bytes long without the NUL.
    const char* traceProviderName;
    // Keyword set on every adapter event.
    uint64_t traceKeyword;
} OpenVmmHyperVHostParams;

// Asynchronous functions share one contract: a call that fails returns an
// error and never invokes its callback; a call that succeeds invokes its
// callback exactly once, possibly before the call returns. Operations on a
// worker run in submission order; callbacks for different operations may be
// invoked in any order, so order by `sequence`. The callback and, where
// present, `operationId` are required; a NULL one fails the call with
// `E_POINTER`.
//
// Return values and callbacks carry only an HRESULT. The adapter writes the
// reason for each failure to the host's ETW provider.

// Functions in `OpenVmmHyperVApiV1.worker`. Each acts on one worker returned
// by `createWorker`.
typedef struct OpenVmmHyperVWorkerApiV1 {
    // Connects to `openvmm.exe` and creates the VM paused.
    OpenVmmHyperVOpFn initialize;

    // Destroys the worker. On success the handle is invalid once the call
    // returns; on failure it stays valid. The completion (operation ID 0,
    // sequence 0) runs after every other callback for this worker, and no
    // callback for it runs afterwards.
    HRESULT(WINAPI* destroy)(
        OpenVmmHyperVWorker* worker,
        OpenVmmHyperVOnCompleteFn onComplete,
        void* context);

    // `duplicateProcessHandle` and `duplicateJobHandle` each return a new
    // handle that the caller owns and closes with `CloseHandle`. On failure,
    // they set the output handle to NULL unless the output pointer is NULL,
    // which fails with `E_POINTER`.
    HRESULT(WINAPI* duplicateProcessHandle)(
        const OpenVmmHyperVWorker* worker,
        HANDLE* processHandle);

    // The job kills `openvmm.exe` when its last handle closes.
    HRESULT(WINAPI* duplicateJobHandle)(
        const OpenVmmHyperVWorker* worker,
        HANDLE* jobHandle);

    // Writes the process ID of `openvmm.exe`. Fails with `E_POINTER` when
    // `processId` is NULL.
    HRESULT(WINAPI* getProcessId)(
        const OpenVmmHyperVWorker* worker,
        uint32_t* processId);

    OpenVmmHyperVOpFn start;
    OpenVmmHyperVOpFn pause;
    OpenVmmHyperVOpFn resume;

    // Requests ACPI shutdown and waits for the guest to halt, or tears the VM
    // down when `force != 0`. Stopping is terminal: afterwards `initialize`
    // and the other state operations fail with
    // `HRESULT_FROM_WIN32(ERROR_INVALID_STATE)`, and further stops succeed.
    HRESULT(WINAPI* shutdown)(
        OpenVmmHyperVWorker* worker,
        uint8_t force,
        OpenVmmHyperVOnCompleteFn onComplete,
        void* context,
        uint64_t* operationId);

    // Invokes the Hyper-V Shutdown Integration Component
    // (`MECHANISM_HYPERV_IC`) for guest power-off, reboot, or hibernate
    // without tearing down the worker. `operation` is an
    // `OpenVmmHyperVGuestPowerOp`. `force != 0` sets the IC's force flag,
    // whose meaning is up to the guest; unlike `shutdown`, it never tears the
    // VM down. Completes once the guest IC acknowledges the request, or with
    // `HRESULT_FROM_WIN32(ERROR_NOT_READY)` when the guest cannot accept it
    // yet, for example before its Shutdown IC connects.
    HRESULT(WINAPI* guestShutdown)(
        OpenVmmHyperVWorker* worker,
        uint32_t operation,
        uint8_t force,
        OpenVmmHyperVOnCompleteFn onComplete,
        void* context,
        uint64_t* operationId);

    // Tears down the guest VM; `openvmm.exe` stays alive until `destroy`.
    OpenVmmHyperVOpFn powerOff;

    // Aborts a queued or in-flight operation; its completion reports
    // `E_ABORT`. No effect on completed or unknown operations. A command
    // already sent to `openvmm.exe` may still take effect.
    HRESULT(WINAPI* cancel)(
        OpenVmmHyperVWorker* worker,
        uint64_t operationId);

    // Queries the live VM state (diagnostic; not ordered with operations).
    HRESULT(WINAPI* queryState)(
        OpenVmmHyperVWorker* worker,
        OpenVmmHyperVOnStateFn onState,
        void* context);

    // Reserved for future detach, attach, and modify operations; NULL.
    const void* reservedDetach;
    const void* reservedAttach;
    const void* reservedModify;
} OpenVmmHyperVWorkerApiV1;

typedef struct OpenVmmHyperVApiV1 {
    // Set by the caller to the size of its table, at least
    // `sizeof(OpenVmmHyperVApiV1)`. The adapter fills the V1 table and sets
    // this field to the V1 size.
    uint32_t structSize;
    uint32_t abiVersion;

    // Creates a context that writes to the ETW provider in `hostParams`. The
    // host creates workers from the context and closes it with
    // `closeContext` before it unloads the DLL. Contexts are independent and
    // may use different providers. On failure, writes NULL to `*context`
    // when `context` is not NULL.
    HRESULT(WINAPI* createContext)(
        const OpenVmmHyperVHostParams* hostParams,
        OpenVmmHyperVContext** context);

    // Frees the context once all of its workers are destroyed and all of its
    // runtime threads have exited. `waitHandle` must not be NULL; it receives
    // NULL unless this returns E_PENDING. Returns:
    //
    // - S_OK when the context is freed.
    // - E_PENDING while a runtime thread is still exiting. `*waitHandle` then
    //   holds a handle, with only SYNCHRONIZE access, that is signaled once
    //   that thread has exited. The host waits on it, closes it with
    //   CloseHandle, and calls again.
    // - HRESULT_FROM_WIN32(ERROR_BUSY) while a worker of the context has not
    //   finished `worker.destroy`, or something else still holds the context.
    // - RPC_E_WRONG_THREAD when called from an adapter callback.
    //
    // Any failure leaves the context valid. While this function runs, and
    // after it returns S_OK, the host must not pass the context to any
    // function. The DLL may be unloaded once every context is closed and
    // every adapter call on every host thread, including `worker.destroy`,
    // has returned.
    HRESULT(WINAPI* closeContext)(
        OpenVmmHyperVContext* context,
        HANDLE* waitHandle);

    // Spawns `openvmm.exe` and returns the worker. Does not wait for the VM;
    // call `worker.initialize` next.
    HRESULT(WINAPI* createWorker)(
        OpenVmmHyperVContext* context,
        const OpenVmmHyperVCreateParams* params,
        OpenVmmHyperVWorker** worker);

    // Functions that act on one worker.
    OpenVmmHyperVWorkerApiV1 worker;
} OpenVmmHyperVApiV1;

// Writes the function table to `api` and has no other effect. Call it before
// any other adapter function, and then call `createContext`. Returns
// `E_POINTER` if `api` is NULL, `E_NOINTERFACE` if the adapter does not
// support `requestedAbiVersion`, and `E_INVALIDARG` if `api->structSize` is
// smaller than the table for that version. On failure, `api` is unchanged.
typedef HRESULT(WINAPI* OpenVmmHyperVGetApiFn)(
    uint32_t requestedAbiVersion,
    OpenVmmHyperVApiV1* api);

HRESULT WINAPI OpenVmmHyperVGetApi(
    uint32_t requestedAbiVersion,
    OpenVmmHyperVApiV1* api);

#ifdef __cplusplus
}
#endif
