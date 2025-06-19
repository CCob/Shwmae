#include <windows.h>
#include <winsvc.h>
#include <MinHook.h>

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cwchar>
#include <cwctype>
#include <deque>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <utility>

namespace {
    constexpr uint32_t ConfigurationVersion = 3;
    constexpr size_t MaximumQueuedEvents = 128;

    struct HookConfiguration {
        uint32_t Size;
        uint32_t Version;
        uint64_t OpenContainerRva;
        uint64_t AddExistingContainerRva;
        uint64_t AddNewContainerRva;
        uint64_t AuthenticateProtectorRva;
        uint64_t DuplicateTicketRva;
        uint64_t CloseContainerRva;
        const wchar_t* PipeName;
        wchar_t* ErrorBuffer;
        int32_t ErrorBufferCharacters;
        int32_t Reserved;
    };

    static_assert(sizeof(HookConfiguration) == 80, "Hook configuration ABI changed");

    using OpenContainer = int(WINAPI*)(void*, void*, void*);
    using AddContainer = int(WINAPI*)(void*, void*, int, void*);
    using AuthenticateProtector = int(WINAPI*)(void*, void*, uint16_t, int,
        void*, void*, void*, void*);
    using DuplicateTicket = int(WINAPI*)(void*, void*, int64_t, int64_t*);
    using CloseContainer = int(WINAPI*)(void*, void*);

    class HookException final : public std::exception {
    public:
        HookException(HRESULT result, std::wstring message) :
            result_(result), message_(std::move(message)) {
        }

        HRESULT Result() const noexcept { return result_; }
        const std::wstring& Message() const noexcept { return message_; }

    private:
        HRESULT result_;
        std::wstring message_;
    };

    std::mutex g_controlMutex;
    std::mutex g_errorMutex;
    std::wstring g_lastError;
    SRWLOCK g_stateLock = SRWLOCK_INIT;

    std::wstring Win32Message(DWORD error) {
        wchar_t* text = nullptr;
        const DWORD count = FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER |
            FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
            nullptr, error, 0, reinterpret_cast<wchar_t*>(&text), 0, nullptr);
        std::wstring result = count && text ? std::wstring(text, count) : L"Unknown error";
        if (text)
            LocalFree(text);
        while (!result.empty() && (result.back() == L'\r' || result.back() == L'\n'))
            result.pop_back();
        return result;
    }

    [[noreturn]] void ThrowWin32(const wchar_t* operation) {
        const DWORD error = GetLastError();
        throw HookException(HRESULT_FROM_WIN32(error),
            std::wstring(operation) + L": " + Win32Message(error));
    }

    [[noreturn]] void ThrowMinHook(const wchar_t* operation, MH_STATUS status) {
        const char* narrow = MH_StatusToString(status);
        std::wstring detail;
        if (narrow) {
            while (*narrow)
                detail.push_back(static_cast<unsigned char>(*narrow++));
        }
        throw HookException(E_FAIL, std::wstring(operation) + L": " + detail);
    }

    void CheckMinHook(const wchar_t* operation, MH_STATUS status) {
        if (status != MH_OK)
            ThrowMinHook(operation, status);
    }

    void SetLastErrorText(const std::wstring& message) {
        std::lock_guard<std::mutex> lock(g_errorMutex);
        g_lastError = message;
    }

    std::wstring NormalizePipeName(const wchar_t* value) {
        if (!value)
            throw HookException(E_INVALIDARG, L"The ShwmaeHook pipe name is missing");
        std::wstring name(value);
        constexpr wchar_t prefix[] = L"\\\\.\\pipe\\";
        if (name.compare(0, ARRAYSIZE(prefix) - 1, prefix) == 0)
            name.erase(0, ARRAYSIZE(prefix) - 1);
        bool onlyWhitespace = true;
        for (const wchar_t character : name) {
            if (character == L'\\' || character == L'/')
                throw HookException(E_INVALIDARG, L"The named-pipe name is invalid");
            if (!iswspace(character))
                onlyWhitespace = false;
        }
        if (name.empty() || onlyWhitespace)
            throw HookException(E_INVALIDARG, L"A named-pipe name is required");
        return name;
    }

    bool IsEmptyGuid(const GUID& id) noexcept {
        const GUID empty{};
        return InlineIsEqualGUID(id, empty) != FALSE;
    }

    bool TryReadGuid(const void* address, GUID* value) noexcept {
        __try {
            if (!address || !value)
                return false;
            *value = *static_cast<const GUID*>(address);
            return true;
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            return false;
        }
    }

    bool TryReadPointer(const void* address, void** value) noexcept {
        __try {
            if (!address || !value)
                return false;
            *value = *static_cast<void* const*>(address);
            return true;
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            return false;
        }
    }

    bool TryCopyWide(wchar_t* destination, const wchar_t* source,
        size_t length) noexcept {
        __try {
            wmemcpy(destination, source, length);
            destination[length] = L'\0';
            return true;
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            return false;
        }
    }

    bool TryReadInt32(const void* address, int32_t* value) noexcept {
        __try {
            if (!address || !value)
                return false;
            *value = *static_cast<const int32_t*>(address);
            return true;
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            return false;
        }
    }

    bool TryReadInt64(const void* address, int64_t* value) noexcept {
        __try {
            if (!address || !value)
                return false;
            *value = *static_cast<const int64_t*>(address);
            return true;
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            return false;
        }
    }

    class Publisher final {
    public:
        explicit Publisher(const std::wstring& pipeName) :
            pipePath_(L"\\\\.\\pipe\\" + pipeName) {
            stopEvent_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            wakeEvent_ = CreateEventW(nullptr, FALSE, FALSE, nullptr);
            if (!stopEvent_ || !wakeEvent_) {
                const DWORD error = GetLastError();
                CloseHandles();
                SetLastError(error);
                ThrowWin32(L"CreateEvent(ShwmaeHook publisher)");
            }
            thread_ = CreateThread(nullptr, 0, ThreadEntry, this, 0, nullptr);
            if (!thread_) {
                const DWORD error = GetLastError();
                CloseHandles();
                SetLastError(error);
                ThrowWin32(L"CreateThread(ShwmaeHook publisher)");
            }
        }

        Publisher(const Publisher&) = delete;
        Publisher& operator=(const Publisher&) = delete;

        ~Publisher() { Stop(); }

        void Publish(const GUID& containerId, int64_t cacheTicket,
            int64_t duplicatedTransactionTicket) noexcept {
            if (IsEmptyGuid(containerId) || cacheTicket == 0 ||
                duplicatedTransactionTicket == 0 ||
                WaitForSingleObject(stopEvent_, 0) == WAIT_OBJECT_0) {
                return;
            }
            try {
                std::lock_guard<std::mutex> lock(queueMutex_);
                if (queue_.size() == MaximumQueuedEvents)
                    queue_.pop_front();
                queue_.push_back({ containerId, cacheTicket,
                    duplicatedTransactionTicket });
                SetEvent(wakeEvent_);
            } catch (...) {
            }
        }

        void Stop() noexcept {
            if (stopEvent_)
                SetEvent(stopEvent_);
            if (wakeEvent_)
                SetEvent(wakeEvent_);
            if (thread_) {
                WaitForSingleObject(thread_, INFINITE);
                CloseHandle(thread_);
                thread_ = nullptr;
            }
            CloseHandles();
        }

    private:
        struct Event {
            GUID ContainerId;
            int64_t CacheTicket;
            int64_t DuplicatedTransactionTicket;
        };

        std::wstring pipePath_;
        std::mutex queueMutex_;
        std::deque<Event> queue_;
        HANDLE stopEvent_ = nullptr;
        HANDLE wakeEvent_ = nullptr;
        HANDLE thread_ = nullptr;

        static DWORD WINAPI ThreadEntry(void* parameter) noexcept {
            static_cast<Publisher*>(parameter)->Loop();
            return 0;
        }

        void Loop() noexcept {
            Event current{};
            bool hasCurrent = false;
            const HANDLE waits[] = { stopEvent_, wakeEvent_ };
            while (WaitForSingleObject(stopEvent_, 0) != WAIT_OBJECT_0) {
                if (!hasCurrent) {
                    std::lock_guard<std::mutex> lock(queueMutex_);
                    if (!queue_.empty()) {
                        current = queue_.front();
                        queue_.pop_front();
                        hasCurrent = true;
                    }
                }
                if (!hasCurrent) {
                    WaitForMultipleObjects(ARRAYSIZE(waits), waits, FALSE, 500);
                    continue;
                }
                if (TryPublish(current)) {
                    hasCurrent = false;
                    continue;
                }
                WaitForSingleObject(stopEvent_, 250);
            }
        }

        bool TryPublish(const Event& event) noexcept {
            HANDLE pipe = CreateFileW(pipePath_.c_str(), GENERIC_WRITE, 0, nullptr,
                OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (pipe == INVALID_HANDLE_VALUE) {
                if (GetLastError() == ERROR_PIPE_BUSY)
                    WaitNamedPipeW(pipePath_.c_str(), 500);
                return false;
            }

            char payload[128]{};
            const GUID& id = event.ContainerId;
            const int length = std::snprintf(payload, sizeof(payload),
                "%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x\t%016llX\t%016llX\r\n",
                id.Data1, id.Data2, id.Data3,
                id.Data4[0], id.Data4[1], id.Data4[2], id.Data4[3],
                id.Data4[4], id.Data4[5], id.Data4[6], id.Data4[7],
                static_cast<unsigned long long>(event.CacheTicket),
                static_cast<unsigned long long>(event.DuplicatedTransactionTicket));
            DWORD written = 0;
            const bool success = length > 0 && static_cast<size_t>(length) < sizeof(payload) &&
                WriteFile(pipe, payload, static_cast<DWORD>(length), &written, nullptr) &&
                written == static_cast<DWORD>(length);
            CloseHandle(pipe);
            return success;
        }

        void CloseHandles() noexcept {
            if (wakeEvent_) {
                CloseHandle(wakeEvent_);
                wakeEvent_ = nullptr;
            }
            if (stopEvent_) {
                CloseHandle(stopEvent_);
                stopEvent_ = nullptr;
            }
        }
    };

    struct HookState {
        explicit HookState(const std::wstring& pipeName) : publisher(pipeName) {}

        Publisher publisher;
        std::mutex containersMutex;
        std::unordered_map<void*, GUID> containers;
        volatile LONG activeCalls = 0;
        OpenContainer openOriginal = nullptr;
        AddContainer addExistingOriginal = nullptr;
        OpenContainer addNewOriginal = nullptr;
        AuthenticateProtector authenticateOriginal = nullptr;
        DuplicateTicket duplicateTicket = nullptr;
        CloseContainer closeOriginal = nullptr;
    };

    HookState* g_state = nullptr;

    HookState* AcquireState() noexcept {
        AcquireSRWLockShared(&g_stateLock);
        HookState* state = g_state;
        if (state)
            InterlockedIncrement(&state->activeCalls);
        ReleaseSRWLockShared(&g_stateLock);
        return state;
    }

    void ReleaseState(HookState* state) noexcept {
        if (state)
            InterlockedDecrement(&state->activeCalls);
    }

    class StateReference final {
    public:
        StateReference() noexcept : state_(AcquireState()) {}
        ~StateReference() { ReleaseState(state_); }
        HookState* Get() const noexcept { return state_; }
    private:
        HookState* state_;
    };

    void TrackContainer(HookState* state, int result, void* containerId,
        void* containerContext) noexcept {
        if (!state || result < 0)
            return;
        GUID id{};
        void* context = nullptr;
        if (!TryReadGuid(containerId, &id) || IsEmptyGuid(id) ||
            !TryReadPointer(containerContext, &context) || !context) {
            return;
        }
        try {
            std::lock_guard<std::mutex> lock(state->containersMutex);
            state->containers[context] = id;
        } catch (...) {
        }
    }

    int WINAPI OpenContainerDetour(void* binding, void* containerId,
        void* containerContext) noexcept {
        StateReference reference;
        HookState* state = reference.Get();
        if (!state || !state->openOriginal)
            return E_UNEXPECTED;
        const int result = state->openOriginal(binding, containerId, containerContext);
        TrackContainer(state, result, containerId, containerContext);
        return result;
    }

    int WINAPI AddExistingContainerDetour(void* binding, void* containerId, int flags,
        void* containerContext) noexcept {
        StateReference reference;
        HookState* state = reference.Get();
        if (!state || !state->addExistingOriginal)
            return E_UNEXPECTED;
        const int result = state->addExistingOriginal(binding, containerId, flags,
            containerContext);
        TrackContainer(state, result, containerId, containerContext);
        return result;
    }

    int WINAPI AddNewContainerDetour(void* binding, void* containerId,
        void* containerContext) noexcept {
        StateReference reference;
        HookState* state = reference.Get();
        if (!state || !state->addNewOriginal)
            return E_UNEXPECTED;
        const int result = state->addNewOriginal(binding, containerId, containerContext);
        TrackContainer(state, result, containerId, containerContext);
        return result;
    }

    int WINAPI AuthenticateProtectorDetour(void* binding, void* containerContext,
        uint16_t protectorType, int dataLength, void* data, void* status,
        void* cacheTicket, void* transactionTicket) noexcept {
        StateReference reference;
        HookState* state = reference.Get();
        if (!state || !state->authenticateOriginal)
            return E_UNEXPECTED;
        const int result = state->authenticateOriginal(binding, containerContext,
            protectorType, dataLength, data, status, cacheTicket, transactionTicket);
        if (result < 0 || !state->duplicateTicket)
            return result;

        int32_t authenticationStatus = -1;
        int64_t cache = 0;
        int64_t transaction = 0;
        if (!TryReadInt32(status, &authenticationStatus) || authenticationStatus != 0 ||
            !TryReadInt64(cacheTicket, &cache) || cache == 0 ||
            !TryReadInt64(transactionTicket, &transaction) || transaction == 0) {
            return result;
        }

        GUID containerId{};
        try {
            std::lock_guard<std::mutex> lock(state->containersMutex);
            const auto entry = state->containers.find(containerContext);
            if (entry == state->containers.end())
                return result;
            containerId = entry->second;
        } catch (...) {
            return result;
        }

        int64_t duplicatedTransactionTicket = 0;
        if (state->duplicateTicket(binding, containerContext, transaction,
            &duplicatedTransactionTicket) >= 0 && duplicatedTransactionTicket != 0) {
            state->publisher.Publish(containerId, cache,
                duplicatedTransactionTicket);
        }
        return result;
    }

    int WINAPI CloseContainerDetour(void* binding, void* containerContext) noexcept {
        StateReference reference;
        HookState* state = reference.Get();
        if (!state || !state->closeOriginal)
            return E_UNEXPECTED;
        void* context = nullptr;
        TryReadPointer(containerContext, &context);
        const int result = state->closeOriginal(binding, containerContext);
        if (context) {
            try {
                std::lock_guard<std::mutex> lock(state->containersMutex);
                state->containers.erase(context);
            } catch (...) {
            }
        }
        return result;
    }

    void VerifyServiceProcess() {
        SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
        if (!manager)
            ThrowWin32(L"OpenSCManager");
        SC_HANDLE service = OpenServiceW(manager, L"NgcCtnrSvc", SERVICE_QUERY_STATUS);
        if (!service) {
            const DWORD error = GetLastError();
            CloseServiceHandle(manager);
            SetLastError(error);
            ThrowWin32(L"OpenService(NgcCtnrSvc)");
        }
        SERVICE_STATUS_PROCESS status{};
        DWORD required = 0;
        const BOOL queried = QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO,
            reinterpret_cast<BYTE*>(&status), sizeof(status), &required);
        const DWORD error = queried ? ERROR_SUCCESS : GetLastError();
        CloseServiceHandle(service);
        CloseServiceHandle(manager);
        if (!queried) {
            SetLastError(error);
            ThrowWin32(L"QueryServiceStatusEx(NgcCtnrSvc)");
        }
        if (status.dwProcessId != GetCurrentProcessId())
            throw HookException(E_ACCESSDENIED,
                L"ShwmaeHook was not loaded in the NgcCtnrSvc service process");
    }

    size_t ModuleSize(HMODULE module) {
        const auto dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(module);
        if (!dos || dos->e_magic != IMAGE_DOS_SIGNATURE)
            throw HookException(E_FAIL, L"NgcIsoCtnr.dll has an invalid DOS header");
        const auto nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(
            reinterpret_cast<const uint8_t*>(module) + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE ||
            nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
            throw HookException(E_FAIL, L"NgcIsoCtnr.dll is not a valid x64 image");
        }
        return nt->OptionalHeader.SizeOfImage;
    }

    void* ResolveTarget(HMODULE module, size_t moduleSize, uint64_t rva,
        const wchar_t* field) {
        if (rva == 0 || rva >= moduleSize)
            throw HookException(E_INVALIDARG,
                std::wstring(field) + L" is outside NgcIsoCtnr.dll");
        return reinterpret_cast<uint8_t*>(module) + rva;
    }

    void CreateHook(void* target, void* detour, void** original,
        const wchar_t* name) {
        const MH_STATUS status = MH_CreateHook(target, detour, original);
        if (status != MH_OK)
            ThrowMinHook((std::wstring(L"MH_CreateHook(") + name + L")").c_str(), status);
    }

    HRESULT Install(const HookConfiguration& configuration) {
        std::lock_guard<std::mutex> control(g_controlMutex);
        if (g_state)
            throw HookException(HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS),
                L"ShwmaeHook is already installed");
        if (configuration.Size != sizeof(HookConfiguration))
            throw HookException(E_INVALIDARG,
                L"The ShwmaeHook configuration size is invalid");
        if (configuration.Version != ConfigurationVersion)
            throw HookException(E_INVALIDARG,
                L"The ShwmaeHook configuration version is unsupported");

        VerifyServiceProcess();
        HMODULE module = GetModuleHandleW(L"NgcIsoCtnr.dll");
        if (!module)
            throw HookException(HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND),
                L"NgcIsoCtnr.dll is not loaded");
        const size_t moduleSize = ModuleSize(module);
        const std::wstring pipeName = NormalizePipeName(configuration.PipeName);

        std::unique_ptr<HookState> state(new HookState(pipeName));
        bool minHookInitialized = false;
        try {
            CheckMinHook(L"MH_Initialize", MH_Initialize());
            minHookInitialized = true;
            CreateHook(ResolveTarget(module, moduleSize, configuration.OpenContainerRva,
                L"OpenContainerRva"), reinterpret_cast<void*>(OpenContainerDetour),
                reinterpret_cast<void**>(&state->openOriginal), L"OpenContainer");
            CreateHook(ResolveTarget(module, moduleSize,
                configuration.AddExistingContainerRva, L"AddExistingContainerRva"),
                reinterpret_cast<void*>(AddExistingContainerDetour),
                reinterpret_cast<void**>(&state->addExistingOriginal), L"AddExistingContainer");
            CreateHook(ResolveTarget(module, moduleSize, configuration.AddNewContainerRva,
                L"AddNewContainerRva"), reinterpret_cast<void*>(AddNewContainerDetour),
                reinterpret_cast<void**>(&state->addNewOriginal), L"AddNewContainer");
            CreateHook(ResolveTarget(module, moduleSize,
                configuration.AuthenticateProtectorRva, L"AuthenticateProtectorRva"),
                reinterpret_cast<void*>(AuthenticateProtectorDetour),
                reinterpret_cast<void**>(&state->authenticateOriginal), L"AuthenticateProtector");
            state->duplicateTicket = reinterpret_cast<DuplicateTicket>(ResolveTarget(module,
                moduleSize, configuration.DuplicateTicketRva, L"DuplicateTicketRva"));
            CreateHook(ResolveTarget(module, moduleSize, configuration.CloseContainerRva,
                L"CloseContainerRva"), reinterpret_cast<void*>(CloseContainerDetour),
                reinterpret_cast<void**>(&state->closeOriginal), L"CloseContainer");

            AcquireSRWLockExclusive(&g_stateLock);
            g_state = state.get();
            ReleaseSRWLockExclusive(&g_stateLock);
            const MH_STATUS enabled = MH_EnableHook(MH_ALL_HOOKS);
            if (enabled != MH_OK) {
                AcquireSRWLockExclusive(&g_stateLock);
                g_state = nullptr;
                ReleaseSRWLockExclusive(&g_stateLock);
                ThrowMinHook(L"MH_EnableHook", enabled);
            }
            state.release();
            SetLastErrorText(L"");
            return S_OK;
        } catch (...) {
            if (minHookInitialized)
                MH_Uninitialize();
            throw;
        }
    }

    HRESULT Uninstall() {
        std::lock_guard<std::mutex> control(g_controlMutex);
        AcquireSRWLockShared(&g_stateLock);
        HookState* state = g_state;
        ReleaseSRWLockShared(&g_stateLock);
        if (!state)
            return S_OK;

        CheckMinHook(L"MH_DisableHook", MH_DisableHook(MH_ALL_HOOKS));
        AcquireSRWLockExclusive(&g_stateLock);
        g_state = nullptr;
        ReleaseSRWLockExclusive(&g_stateLock);
        while (InterlockedCompareExchange(&state->activeCalls, 0, 0) != 0)
            Sleep(1);
        state->publisher.Stop();
        const MH_STATUS uninitialized = MH_Uninitialize();
        delete state;
        CheckMinHook(L"MH_Uninitialize", uninitialized);
        return S_OK;
    }

    void CopyError(const HookConfiguration* configuration) noexcept {
        if (!configuration || !configuration->ErrorBuffer ||
            configuration->ErrorBufferCharacters <= 0) {
            return;
        }
        std::wstring message;
        {
            std::lock_guard<std::mutex> lock(g_errorMutex);
            message = g_lastError;
        }
        const size_t capacity = static_cast<size_t>(configuration->ErrorBufferCharacters);
        const size_t length = (std::min)(message.size(), capacity - 1);
        TryCopyWide(configuration->ErrorBuffer, message.data(), length);
    }
}

extern "C" int WINAPI ShwmaeHookInstall(const HookConfiguration* configuration) noexcept {
    try {
        if (!configuration)
            throw HookException(E_POINTER, L"The ShwmaeHook configuration is missing");
        return Install(*configuration);
    } catch (const HookException& exception) {
        SetLastErrorText(exception.Message());
        CopyError(configuration);
        return exception.Result();
    } catch (const std::exception& exception) {
        std::wstring message = L"ShwmaeHook failed: ";
        const char* text = exception.what();
        while (text && *text)
            message.push_back(static_cast<unsigned char>(*text++));
        SetLastErrorText(message);
        CopyError(configuration);
        return E_FAIL;
    } catch (...) {
        SetLastErrorText(L"ShwmaeHook failed with an unknown error");
        CopyError(configuration);
        return E_FAIL;
    }
}

extern "C" int WINAPI ShwmaeHookUninstall(void*) noexcept {
    try {
        return Uninstall();
    } catch (const HookException& exception) {
        SetLastErrorText(exception.Message());
        return exception.Result();
    } catch (...) {
        SetLastErrorText(L"ShwmaeHook uninstall failed with an unknown error");
        return E_FAIL;
    }
}

extern "C" int WINAPI ShwmaeHookGetLastError(wchar_t* buffer, int capacity) noexcept {
    if (!buffer || capacity <= 0)
        return 0;
    std::wstring message;
    {
        std::lock_guard<std::mutex> lock(g_errorMutex);
        message = g_lastError;
    }
    const size_t length = (std::min)(message.size(), static_cast<size_t>(capacity - 1));
    return TryCopyWide(buffer, message.data(), length)
        ? static_cast<int>(length)
        : 0;
}

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, void*) {
    if (reason == DLL_PROCESS_ATTACH)
        DisableThreadLibraryCalls(instance);
    return TRUE;
}
