using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

namespace Shwmae.Ngc {
    internal static class NgcHookController {
        const string ServiceName = "NgcCtnrSvc";
        const string TargetModuleName = "NgcIsoCtnr.dll";
        const string HookModuleName = "ShwmaeHook.dll";

        static readonly string[] RequiredSymbols = {
            "c_NgcIsoOpenContainer",
            "c_NgcIsoAddExistingContainer",
            "c_NgcIsoAddNewContainer",
            "c_NgcIsoAuthenticateProtector",
            "c_NgcIsoDuplicateTicket",
            "c_NgcIsoCloseContainer"
        };

        internal static CaptureResult Capture(string hookPath, TimeSpan timeout, bool verbose,
            CancellationToken cancellationToken) {
            hookPath = Path.GetFullPath(hookPath);
            if (!File.Exists(hookPath))
                throw new FileNotFoundException("ShwmaeHook.dll was not found", hookPath);
            if (!Environment.Is64BitProcess ||
                RuntimeInformation.ProcessArchitecture != Architecture.X64) {
                throw new PlatformNotSupportedException(
                    "The native MinHook capture path requires an x64 Shwmae process");
            }

            int processId = GetServiceProcessId();
            EnsureAmd64Process(processId);
            using (var remote = new RemoteHookSession(processId, hookPath, verbose)) {
                var targetModule = FindModule(processId, TargetModuleName, false);
                if (targetModule == null) {
                    cancellationToken.ThrowIfCancellationRequested();
                    string targetPath = Path.Combine(Environment.SystemDirectory,
                        TargetModuleName);
                    remote.LoadTargetModule(targetPath);
                    targetModule = WaitForModule(processId, TargetModuleName,
                        TimeSpan.FromSeconds(5), cancellationToken);
                }
                string architecture = NgcPeImage.ReadArchitecture(targetModule.Path);
                if (!string.Equals(architecture, "Amd64", StringComparison.Ordinal)) {
                    throw new PlatformNotSupportedException(
                        $"ShwmaeHook cannot instrument {TargetModuleName} architecture {architecture}; the hook is x64-only");
                }

                var identity = NgcPeImage.ReadPdbIdentity(targetModule.Path);
                if (!string.Equals(identity.PdbName, "NgcIsoCtnr.pdb",
                    StringComparison.OrdinalIgnoreCase)) {
                    throw new InvalidDataException(
                        $"{TargetModuleName} references unexpected PDB '{identity.PdbName}'");
                }
                var symbols = NgcPdbCacheTableResolver.ResolvePublicSymbols(identity,
                    RequiredSymbols);
                if (verbose) {
                    foreach (string name in RequiredSymbols)
                        Console.WriteLine($"[=] {name} RVA 0x{symbols[name]:X}");
                }

                string pipeName = "ShwmaeHook-" + Process.GetCurrentProcess().Id + "-" +
                    Guid.NewGuid().ToString("N");
                using (var pipe = CreatePipe(pipeName))
                using (var cancellationRegistration = cancellationToken.Register(pipe.Dispose)) {
                    Task<CaptureResult> receive = Task.Run(() => ReceiveCapture(pipe));
                    remote.Install(pipeName, symbols);
                    try {
                        Task completed;
                        if (timeout == Timeout.InfiniteTimeSpan) {
                            completed = receive;
                        } else {
                            if (timeout < TimeSpan.Zero)
                                throw new ArgumentOutOfRangeException(nameof(timeout));
                            completed = Task.WhenAny(receive, Task.Delay(timeout,
                                cancellationToken)).GetAwaiter().GetResult();
                            if (completed != receive) {
                                cancellationToken.ThrowIfCancellationRequested();
                                throw new TimeoutException(
                                    $"No protector authentication was observed within {timeout.TotalSeconds:F0} seconds");
                            }
                        }

                        CaptureResult capture;
                        try {
                            capture = receive.GetAwaiter().GetResult();
                        } catch (ObjectDisposedException) when (cancellationToken.IsCancellationRequested) {
                            throw new OperationCanceledException(cancellationToken);
                        } catch (IOException) when (cancellationToken.IsCancellationRequested) {
                            throw new OperationCanceledException(cancellationToken);
                        }
                        return capture;
                    } finally {
                        remote.Uninstall();
                    }
                }
            }
        }

        static void EnsureAmd64Process(int processId) {
            using (var process = new SafeNativeHandle(OpenProcess(0x1000, false,
                processId), true)) {
                if (process.IsInvalid)
                    throw Win32("OpenProcess(NgcCtnrSvc architecture)");
                if (!IsWow64Process2(process, out ushort processMachine,
                    out ushort nativeMachine)) {
                    throw Win32("IsWow64Process2(NgcCtnrSvc)");
                }
                ushort effectiveMachine = processMachine == 0
                    ? nativeMachine
                    : processMachine;
                if (effectiveMachine != 0x8664) {
                    string architecture = effectiveMachine == 0xAA64
                        ? "Arm64"
                        : $"0x{effectiveMachine:X4}";
                    throw new PlatformNotSupportedException(
                        $"NgcCtnrSvc is {architecture}; ShwmaeHook requires an x64 service process");
                }
            }
        }

        static NamedPipeServerStream CreatePipe(string pipeName) {
            var security = new PipeSecurity();
            security.SetAccessRuleProtection(true, false);
            var currentUser = WindowsIdentity.GetCurrent().User;
            if (currentUser == null)
                throw new InvalidOperationException("The current process has no user SID");
            security.AddAccessRule(new PipeAccessRule(currentUser,
                PipeAccessRights.FullControl, AccessControlType.Allow));
            security.AddAccessRule(new PipeAccessRule(
                new SecurityIdentifier(WellKnownSidType.LocalServiceSid, null),
                PipeAccessRights.ReadWrite, AccessControlType.Allow));
            return new NamedPipeServerStream(pipeName, PipeDirection.In, 1,
                PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 4096, 4096, security);
        }

        static CaptureResult ReceiveCapture(NamedPipeServerStream pipe) {
            pipe.WaitForConnection();
            using (var reader = new StreamReader(pipe, new UTF8Encoding(false), false,
                256, true)) {
                string value = reader.ReadLine();
                if (value == null)
                    throw new EndOfStreamException(
                        "ShwmaeHook closed the pipe without a capture event");

                string[] fields = value.Split('\t');
                if (fields.Length != 3 ||
                    !Guid.TryParseExact(fields[0], "D", out var containerId) ||
                    containerId == Guid.Empty ||
                    !ulong.TryParse(fields[1], NumberStyles.AllowHexSpecifier,
                        CultureInfo.InvariantCulture, out var cacheTicketValue) ||
                    cacheTicketValue == 0 ||
                    !ulong.TryParse(fields[2], NumberStyles.AllowHexSpecifier,
                        CultureInfo.InvariantCulture, out var transactionTicketValue) ||
                    transactionTicketValue == 0) {
                    throw new InvalidDataException(
                        "ShwmaeHook returned an invalid capture event");
                }
                return new CaptureResult(containerId, unchecked((long)cacheTicketValue),
                    unchecked((long)transactionTicketValue));
            }
        }

        internal readonly struct CaptureResult {
            internal Guid ContainerId { get; }
            internal long CacheTicket { get; }
            internal long DuplicatedTransactionTicket { get; }

            internal CaptureResult(Guid containerId, long cacheTicket,
                long duplicatedTransactionTicket) {
                ContainerId = containerId;
                CacheTicket = cacheTicket;
                DuplicatedTransactionTicket = duplicatedTransactionTicket;
            }
        }

        static int GetServiceProcessId() {
            using (var manager = new SafeServiceHandle(OpenSCManager(null, null,
                0x0001), true)) {
                if (manager.IsInvalid)
                    throw Win32("OpenSCManager");
                using (var service = new SafeServiceHandle(OpenService(manager,
                    ServiceName, 0x0004), true)) {
                    if (service.IsInvalid)
                        throw Win32("OpenService(NgcCtnrSvc)");
                    var status = new ServiceStatusProcess();
                    if (!QueryServiceStatusEx(service, 0, ref status,
                        Marshal.SizeOf(typeof(ServiceStatusProcess)), out _)) {
                        throw Win32("QueryServiceStatusEx(NgcCtnrSvc)");
                    }
                    if (status.CurrentState != 4 || status.ProcessId == 0)
                        throw new InvalidOperationException("NgcCtnrSvc is not running");
                    return checked((int)status.ProcessId);
                }
            }
        }

        static RemoteModule WaitForModule(int processId, string moduleName,
            TimeSpan timeout, CancellationToken cancellationToken) {
            var deadline = DateTime.UtcNow + timeout;
            do {
                cancellationToken.ThrowIfCancellationRequested();
                var module = FindModule(processId, moduleName, false);
                if (module != null)
                    return module;
                Thread.Sleep(100);
            } while (DateTime.UtcNow < deadline);
            throw new InvalidOperationException(
                $"{moduleName} is not loaded in the NgcCtnrSvc process");
        }

        static RemoteModule FindModule(int processId, string moduleName,
            bool throwOnSnapshotFailure = true) {
            using (var snapshot = new SafeSnapshotHandle(CreateToolhelp32Snapshot(
                0x00000008 | 0x00000010, (uint)processId), true)) {
                if (snapshot.IsInvalid) {
                    if (throwOnSnapshotFailure)
                        throw Win32("CreateToolhelp32Snapshot");
                    return null;
                }
                var entry = new ModuleEntry32 {
                    Size = (uint)Marshal.SizeOf(typeof(ModuleEntry32))
                };
                if (!Module32First(snapshot, ref entry)) {
                    if (throwOnSnapshotFailure)
                        throw Win32("Module32First");
                    return null;
                }
                do {
                    if (string.Equals(entry.Module, moduleName,
                        StringComparison.OrdinalIgnoreCase)) {
                        return new RemoteModule {
                            BaseAddress = entry.BaseAddress,
                            Size = entry.BaseSize,
                            Path = entry.ExePath
                        };
                    }
                } while (Module32Next(snapshot, ref entry));
            }
            return null;
        }

        static Exception Win32(string operation) {
            int error = Marshal.GetLastWin32Error();
            return new Win32Exception(error,
                $"{operation}: {new Win32Exception(error).Message}");
        }

        sealed class RemoteHookSession : IDisposable {
            const uint ProcessAccess = 0x0002 | 0x0008 | 0x0010 | 0x0020 |
                0x0400 | 0x00100000;
            const uint MemCommitReserve = 0x1000 | 0x2000;
            const uint PageReadWrite = 0x04;
            const uint MemRelease = 0x8000;
            const uint InfiniteWait = 0xFFFFFFFF;
            const int ErrorBufferCharacters = 4096;

            readonly int processId;
            readonly string hookPath;
            readonly bool verbose;
            readonly SafeNativeHandle process;
            IntPtr hookModule;
            IntPtr targetModuleReference;
            bool installed;
            bool disposed;

            internal RemoteHookSession(int processId, string hookPath, bool verbose) {
                this.processId = processId;
                this.hookPath = hookPath;
                this.verbose = verbose;
                process = new SafeNativeHandle(OpenProcess(ProcessAccess, false,
                    processId), true);
                if (process.IsInvalid)
                    throw Win32("OpenProcess(NgcCtnrSvc)");
            }

            internal void LoadTargetModule(string path) {
                if (targetModuleReference != IntPtr.Zero)
                    return;
                targetModuleReference = LoadRemoteLibrary(path);
            }

            internal void Install(string pipeName,
                System.Collections.Generic.IReadOnlyDictionary<string, ulong> symbols) {
                hookModule = LoadRemoteLibrary(hookPath);
                uint installRva = ResolveExportRva(hookPath, "ShwmaeHookInstall");

                int configSize = Marshal.SizeOf(typeof(RemoteHookConfiguration));
                byte[] pipeBytes = Encoding.Unicode.GetBytes(pipeName + "\0");
                int pipeOffset = configSize;
                int errorOffset = Align8(checked(pipeOffset + pipeBytes.Length));
                int totalSize = checked(errorOffset + (ErrorBufferCharacters * 2));
                IntPtr remoteBlock = VirtualAllocEx(process, IntPtr.Zero,
                    new UIntPtr((uint)totalSize), MemCommitReserve, PageReadWrite);
                if (remoteBlock == IntPtr.Zero)
                    throw Win32("VirtualAllocEx(hook configuration)");

                try {
                    var configuration = new RemoteHookConfiguration {
                        Size = (uint)configSize,
                        Version = 3,
                        OpenContainerRva = symbols["c_NgcIsoOpenContainer"],
                        AddExistingContainerRva = symbols["c_NgcIsoAddExistingContainer"],
                        AddNewContainerRva = symbols["c_NgcIsoAddNewContainer"],
                        AuthenticateProtectorRva = symbols["c_NgcIsoAuthenticateProtector"],
                        DuplicateTicketRva = symbols["c_NgcIsoDuplicateTicket"],
                        CloseContainerRva = symbols["c_NgcIsoCloseContainer"],
                        PipeName = Add(remoteBlock, pipeOffset),
                        ErrorBuffer = Add(remoteBlock, errorOffset),
                        ErrorBufferCharacters = ErrorBufferCharacters
                    };
                    WriteStructure(remoteBlock, configuration);
                    WriteBytes(Add(remoteBlock, pipeOffset), pipeBytes);

                    int result = unchecked((int)CallRemote(
                        Add(hookModule, installRva), remoteBlock));
                    if (result < 0) {
                        string detail = ReadUnicode(Add(remoteBlock, errorOffset),
                            ErrorBufferCharacters);
                        throw new InvalidOperationException(
                            $"ShwmaeHookInstall failed with 0x{result:X8}" +
                            (string.IsNullOrWhiteSpace(detail) ? string.Empty : $": {detail}"));
                    }
                    installed = true;
                    if (verbose)
                        Console.WriteLine($"[=] Installed ShwmaeHook in NgcCtnrSvc process {processId}");
                } finally {
                    VirtualFreeEx(process, remoteBlock, UIntPtr.Zero, MemRelease);
                }
            }

            internal void Uninstall() {
                if (!installed || hookModule == IntPtr.Zero)
                    return;
                uint uninstallRva = ResolveExportRva(hookPath,
                    "ShwmaeHookUninstall");
                int result = unchecked((int)CallRemote(
                    Add(hookModule, uninstallRva), IntPtr.Zero));
                if (result < 0) {
                    throw new InvalidOperationException(
                        $"ShwmaeHookUninstall failed with 0x{result:X8}");
                }
                installed = false;
                if (verbose)
                    Console.WriteLine("[=] Removed ShwmaeHook hooks");
            }

            void UnloadRemoteLibrary(ref IntPtr module, string moduleName,
                bool requireRemoval) {
                if (module == IntPtr.Zero)
                    return;

                uint result = CallRemote(GetRemoteKernel32Proc("FreeLibrary"), module);
                if (result == 0) {
                    throw new InvalidOperationException(
                        $"FreeLibrary({moduleName}) failed in NgcCtnrSvc");
                }
                module = IntPtr.Zero;

                if (requireRemoval) {
                    var deadline = DateTime.UtcNow.AddSeconds(5);
                    while (FindModule(processId, moduleName, false) != null &&
                        DateTime.UtcNow < deadline) {
                        Thread.Sleep(50);
                    }
                    if (FindModule(processId, moduleName, false) != null) {
                        throw new InvalidOperationException(
                            $"FreeLibrary succeeded but {moduleName} is still loaded in NgcCtnrSvc");
                    }
                }

                if (verbose)
                    Console.WriteLine($"[=] Unloaded {moduleName} from NgcCtnrSvc");
            }

            IntPtr LoadRemoteLibrary(string path) {
                byte[] bytes = Encoding.Unicode.GetBytes(path + "\0");
                IntPtr remotePath = VirtualAllocEx(process, IntPtr.Zero,
                    new UIntPtr((uint)bytes.Length), MemCommitReserve, PageReadWrite);
                if (remotePath == IntPtr.Zero)
                    throw Win32("VirtualAllocEx(DLL path)");
                try {
                    WriteBytes(remotePath, bytes);
                    CallRemote(GetRemoteKernel32Proc("LoadLibraryW"), remotePath);
                } finally {
                    VirtualFreeEx(process, remotePath, UIntPtr.Zero, MemRelease);
                }

                var deadline = DateTime.UtcNow.AddSeconds(5);
                do {
                    var module = FindModule(processId, Path.GetFileName(path));
                    if (module != null) {
                        if (verbose)
                            Console.WriteLine($"[=] Loaded {Path.GetFileName(path)} in NgcCtnrSvc process {processId}");
                        return module.BaseAddress;
                    }
                    Thread.Sleep(50);
                } while (DateTime.UtcNow < deadline);
                throw new InvalidOperationException(
                    $"LoadLibraryW completed but {Path.GetFileName(path)} is not present in the service");
            }

            IntPtr GetRemoteKernel32Proc(string name) {
                IntPtr localModule = GetModuleHandle("kernel32.dll");
                IntPtr localProc = GetProcAddress(localModule, name);
                if (localModule == IntPtr.Zero || localProc == IntPtr.Zero)
                    throw Win32($"GetProcAddress(kernel32!{name})");

                ProcessModule owner = Process.GetCurrentProcess().Modules
                    .Cast<ProcessModule>()
                    .FirstOrDefault(module => {
                        long start = module.BaseAddress.ToInt64();
                        long end = checked(start + module.ModuleMemorySize);
                        long address = localProc.ToInt64();
                        return address >= start && address < end;
                    });
                if (owner == null)
                    throw new InvalidOperationException(
                        $"Could not identify the local module containing {name}");
                var remoteModule = FindModule(processId, owner.ModuleName);
                if (remoteModule == null)
                    throw new InvalidOperationException(
                        $"{owner.ModuleName} is not loaded remotely");
                long rva = checked(localProc.ToInt64() - owner.BaseAddress.ToInt64());
                return Add(remoteModule.BaseAddress, checked((ulong)rva));
            }

            uint CallRemote(IntPtr start, IntPtr parameter) {
                using (var thread = new SafeNativeHandle(CreateRemoteThread(process,
                    IntPtr.Zero, UIntPtr.Zero, start, parameter, 0, out _), true)) {
                    if (thread.IsInvalid)
                        throw Win32("CreateRemoteThread");
                    uint wait = WaitForSingleObject(thread, 30000);
                    if (wait == 0x102)
                        throw new TimeoutException("Remote hook call timed out");
                    if (wait != 0)
                        throw Win32("WaitForSingleObject(remote thread)");
                    if (!GetExitCodeThread(thread, out uint result))
                        throw Win32("GetExitCodeThread");
                    return result;
                }
            }

            void WriteStructure<T>(IntPtr address, T value) where T : struct {
                int size = Marshal.SizeOf(typeof(T));
                IntPtr local = Marshal.AllocHGlobal(size);
                try {
                    Marshal.StructureToPtr(value, local, false);
                    var bytes = new byte[size];
                    Marshal.Copy(local, bytes, 0, bytes.Length);
                    WriteBytes(address, bytes);
                } finally {
                    Marshal.FreeHGlobal(local);
                }
            }

            void WriteBytes(IntPtr address, byte[] bytes) {
                if (!WriteProcessMemory(process, address, bytes, bytes.Length,
                    out var written) || written.ToInt64() != bytes.Length) {
                    throw Win32("WriteProcessMemory");
                }
            }

            string ReadUnicode(IntPtr address, int characters) {
                var bytes = new byte[checked(characters * 2)];
                if (!ReadProcessMemory(process, address, bytes, bytes.Length,
                    out var read) || read.ToInt64() != bytes.Length) {
                    return string.Empty;
                }
                string value = Encoding.Unicode.GetString(bytes);
                int terminator = value.IndexOf('\0');
                return terminator >= 0 ? value.Substring(0, terminator) : value;
            }

            public void Dispose() {
                if (disposed)
                    return;
                disposed = true;
                Exception cleanupError = null;
                try {
                    Uninstall();
                    UnloadRemoteLibrary(ref hookModule, HookModuleName, true);
                } catch (Exception exception) {
                    cleanupError = exception;
                }

                try {
                    UnloadRemoteLibrary(ref targetModuleReference,
                        TargetModuleName, false);
                } catch (Exception exception) {
                    if (cleanupError == null)
                        cleanupError = exception;
                } finally {
                    process.Dispose();
                }

                if (cleanupError != null) {
                    throw new InvalidOperationException(
                        "Failed to cleanly shut down the remote Shwmae hook session",
                        cleanupError);
                }
            }

            static int Align8(int value) {
                return checked((value + 7) & ~7);
            }
        }

        static uint ResolveExportRva(string imagePath, string exportName) {
            IntPtr module = LoadLibraryEx(imagePath, IntPtr.Zero, 0x00000001);
            if (module == IntPtr.Zero)
                throw Win32($"LoadLibraryEx({Path.GetFileName(imagePath)})");
            try {
                IntPtr export = GetProcAddress(module, exportName);
                if (export == IntPtr.Zero)
                    throw Win32($"GetProcAddress({exportName})");
                return checked((uint)(export.ToInt64() - module.ToInt64()));
            } finally {
                FreeLibrary(module);
            }
        }

        static IntPtr Add(IntPtr address, int offset) {
            return new IntPtr(checked(address.ToInt64() + offset));
        }

        static IntPtr Add(IntPtr address, uint offset) {
            return new IntPtr(checked(address.ToInt64() + offset));
        }

        static IntPtr Add(IntPtr address, ulong offset) {
            return new IntPtr(checked(address.ToInt64() + (long)offset));
        }

        sealed class RemoteModule {
            internal IntPtr BaseAddress;
            internal uint Size;
            internal string Path;
        }

        [StructLayout(LayoutKind.Sequential)]
        struct RemoteHookConfiguration {
            public uint Size;
            public uint Version;
            public ulong OpenContainerRva;
            public ulong AddExistingContainerRva;
            public ulong AddNewContainerRva;
            public ulong AuthenticateProtectorRva;
            public ulong DuplicateTicketRva;
            public ulong CloseContainerRva;
            public IntPtr PipeName;
            public IntPtr ErrorBuffer;
            public int ErrorBufferCharacters;
            public int Reserved;
        }

        [StructLayout(LayoutKind.Sequential)]
        struct ServiceStatusProcess {
            public uint ServiceType;
            public uint CurrentState;
            public uint ControlsAccepted;
            public uint Win32ExitCode;
            public uint ServiceSpecificExitCode;
            public uint CheckPoint;
            public uint WaitHint;
            public uint ProcessId;
            public uint ServiceFlags;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct ModuleEntry32 {
            public uint Size;
            public uint ModuleId;
            public uint ProcessId;
            public uint GlobalUsage;
            public uint ProcessUsage;
            public IntPtr BaseAddress;
            public uint BaseSize;
            public IntPtr ModuleHandle;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
            public string Module;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string ExePath;
        }

        sealed class SafeNativeHandle : SafeHandleZeroOrMinusOneIsInvalid {
            internal SafeNativeHandle(IntPtr handle, bool ownsHandle) :
                base(ownsHandle) {
                SetHandle(handle);
            }

            protected override bool ReleaseHandle() {
                return CloseHandle(handle);
            }
        }

        sealed class SafeSnapshotHandle : SafeHandleZeroOrMinusOneIsInvalid {
            internal SafeSnapshotHandle(IntPtr handle, bool ownsHandle) :
                base(ownsHandle) {
                SetHandle(handle);
            }

            protected override bool ReleaseHandle() {
                return CloseHandle(handle);
            }
        }

        sealed class SafeServiceHandle : SafeHandleZeroOrMinusOneIsInvalid {
            internal SafeServiceHandle(IntPtr handle, bool ownsHandle) :
                base(ownsHandle) {
                SetHandle(handle);
            }

            protected override bool ReleaseHandle() {
                return CloseServiceHandle(handle);
            }
        }

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern IntPtr OpenSCManager(string machineName, string databaseName,
            uint desiredAccess);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern IntPtr OpenService(SafeServiceHandle manager, string serviceName,
            uint desiredAccess);

        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool QueryServiceStatusEx(SafeServiceHandle service, int infoLevel,
            ref ServiceStatusProcess status, int bufferSize, out int bytesNeeded);

        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool CloseServiceHandle(IntPtr handle);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern IntPtr OpenProcess(uint desiredAccess, bool inheritHandle,
            int processId);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool IsWow64Process2(SafeNativeHandle process,
            out ushort processMachine, out ushort nativeMachine);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern IntPtr VirtualAllocEx(SafeNativeHandle process, IntPtr address,
            UIntPtr size, uint allocationType, uint protection);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool VirtualFreeEx(SafeNativeHandle process, IntPtr address,
            UIntPtr size, uint freeType);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool WriteProcessMemory(SafeNativeHandle process, IntPtr address,
            byte[] buffer, int size, out IntPtr written);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool ReadProcessMemory(SafeNativeHandle process, IntPtr address,
            byte[] buffer, int size, out IntPtr read);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern IntPtr CreateRemoteThread(SafeNativeHandle process,
            IntPtr threadAttributes, UIntPtr stackSize, IntPtr startAddress,
            IntPtr parameter, uint creationFlags, out uint threadId);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern uint WaitForSingleObject(SafeNativeHandle handle,
            uint milliseconds);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool GetExitCodeThread(SafeNativeHandle thread,
            out uint exitCode);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern IntPtr GetModuleHandle(string moduleName);

        [DllImport("kernel32.dll", CharSet = CharSet.Ansi, SetLastError = true)]
        static extern IntPtr GetProcAddress(IntPtr module, string name);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern IntPtr LoadLibraryEx(string fileName, IntPtr file, uint flags);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool FreeLibrary(IntPtr module);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool CloseHandle(IntPtr handle);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern IntPtr CreateToolhelp32Snapshot(uint flags, uint processId);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true,
            EntryPoint = "Module32FirstW")]
        static extern bool Module32First(SafeSnapshotHandle snapshot,
            ref ModuleEntry32 entry);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true,
            EntryPoint = "Module32NextW")]
        static extern bool Module32Next(SafeSnapshotHandle snapshot,
            ref ModuleEntry32 entry);
    }
}
