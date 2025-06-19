using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using Shwmae.VBS;

namespace Shwmae.Ngc {
    internal sealed class NgcTicketInventory {
        const uint ScManagerConnect = 0x0001;
        const uint ServiceQueryStatus = 0x0004;
        const uint ScStatusProcessInfo = 0;
        const uint ServiceRunning = 4;
        const uint Th32csSnapModule = 0x00000008;
        const uint Th32csSnapModule32 = 0x00000010;
        const uint ProcessQueryInformation = 0x0400;
        const uint ProcessVmRead = 0x0010;
        const ushort ImageFileMachineAmd64 = 0x8664;
        const ushort ImageFileMachineArm64 = 0xAA64;
        const int MaximumUserNodes = 4096;
        const int MaximumContainerNodesPerUser = 4096;

        readonly Dictionary<Guid, List<long>> entries =
            new Dictionary<Guid, List<long>>();

        internal static NgcTicketInventory Read(NgcIsoAbi abi, bool fetchPdb) {
            if (!Environment.Is64BitProcess) {
                throw new PlatformNotSupportedException(
                    "NgcSvc ticket inventory requires a 64-bit Shwmae process");
            }
            var processId = GetNgcSvcProcessId();
            var module = FindNgcSvcModule(processId);
            var version = FileVersionInfo.GetVersionInfo(module.Path).FileVersion;
            version = NormalizeVersion(version);

            using (var process = OpenProcess(ProcessQueryInformation | ProcessVmRead,
                false, processId)) {
                if (process.IsInvalid)
                    throw Win32("OpenProcess(NgcSvc)");

                var architecture = ReadModuleArchitecture(process, module.BaseAddress);
                var managerRva = fetchPdb
                    ? NgcPdbCacheTableResolver.Resolve(
                        ReadModulePdbIdentity(process, module.BaseAddress),
                        architecture, version)
                    : abi.GetNgcSvcCacheTableRva(architecture, version);
                var managerAddress = CheckedAdd(module.BaseAddress, managerRva);
                var manager = ReadBytes(process, managerAddress, 0x18,
                    "ReadProcessMemory(PinCacheManager)");
                var userMapHead = ReadUInt64(manager, 0x08);
                var userMapCount = ReadUInt64(manager, 0x10);
                if (userMapCount > MaximumUserNodes)
                    throw new InvalidOperationException("NgcSvc user-map count exceeds safety limit");

                var inventory = new NgcTicketInventory();
                if (userMapCount == 0)
                    return inventory;
                EnsurePointer(userMapHead, "NgcSvc user-map head");

                var head = ReadBytes(process, userMapHead, 0x48,
                    "ReadProcessMemory(user-map head)");
                var root = ReadUInt64(head, 0x08);
                var stack = new Stack<ulong>();
                var visited = new HashSet<ulong>();
                if (root != userMapHead)
                    stack.Push(root);

                while (stack.Count != 0) {
                    var address = stack.Pop();
                    if (address == userMapHead)
                        continue;
                    EnsurePointer(address, "NgcSvc user-map node");
                    if (!visited.Add(address))
                        throw new InvalidOperationException("NgcSvc user map contains an invalid cycle");
                    if (visited.Count > (long)userMapCount || visited.Count > MaximumUserNodes)
                        throw new InvalidOperationException("NgcSvc user map is inconsistent");

                    var node = ReadBytes(process, address, 0x48,
                        "ReadProcessMemory(user-map node)");
                    if (node[0x19] != 0)
                        continue;

                    var cacheEntry = ReadUInt64(node, 0x38);
                    if (IsAlignedPointer(cacheEntry))
                        inventory.ReadContainerList(process, cacheEntry);

                    var right = ReadUInt64(node, 0x10);
                    var left = ReadUInt64(node, 0x00);
                    if (right != userMapHead)
                        stack.Push(right);
                    if (left != userMapHead)
                        stack.Push(left);
                }

                if ((ulong)visited.Count != userMapCount)
                    throw new InvalidOperationException("NgcSvc user-map element count mismatch");
                return inventory;
            }
        }

        internal IReadOnlyList<long> FindForContainer(Guid containerId) {
            return entries.TryGetValue(containerId, out var tickets)
                ? tickets
                : Array.Empty<long>();
        }

        void ReadContainerList(SafeProcessHandle process, ulong cacheEntryAddress) {
            var cache = ReadBytes(process, cacheEntryAddress, 0x50,
                "ReadProcessMemory(UserCacheEntry)");
            var listHead = ReadUInt64(cache, 0x40);
            var listCount = ReadUInt64(cache, 0x48);
            if (listCount > MaximumContainerNodesPerUser)
                throw new InvalidOperationException("NgcSvc container-list count exceeds safety limit");
            if (listCount == 0)
                return;
            EnsurePointer(listHead, "NgcSvc container-list head");

            var head = ReadBytes(process, listHead, 0x20,
                "ReadProcessMemory(container-list head)");
            var current = ReadUInt64(head, 0x00);
            var visited = new HashSet<ulong>();
            while (current != listHead) {
                EnsurePointer(current, "NgcSvc container-list node");
                if (!visited.Add(current))
                    throw new InvalidOperationException("NgcSvc container list contains an invalid cycle");
                if (visited.Count > (long)listCount ||
                    visited.Count > MaximumContainerNodesPerUser) {
                    throw new InvalidOperationException("NgcSvc container list is inconsistent");
                }

                var node = ReadBytes(process, current, 0x20,
                    "ReadProcessMemory(container-list node)");
                var entryAddress = ReadUInt64(node, 0x10);
                if (IsAlignedPointer(entryAddress)) {
                    var entry = ReadBytes(process, entryAddress, 0x18,
                        "ReadProcessMemory(container-cache entry)");
                    var containerIdBytes = new byte[16];
                    Buffer.BlockCopy(entry, 0, containerIdBytes, 0, containerIdBytes.Length);
                    var containerId = new Guid(containerIdBytes);
                    var ticket = unchecked((long)ReadUInt64(entry, 0x10));
                    if (ticket != 0) {
                        if (!entries.TryGetValue(containerId, out var tickets)) {
                            tickets = new List<long>();
                            entries.Add(containerId, tickets);
                        }
                        if (!tickets.Contains(ticket))
                            tickets.Add(ticket);
                    }
                }
                current = ReadUInt64(node, 0x00);
            }
        }

        static int GetNgcSvcProcessId() {
            using (var manager = new SafeServiceHandle(OpenSCManager(null, null,
                ScManagerConnect), true)) {
                if (manager.IsInvalid)
                    throw Win32("OpenSCManager");
                using (var service = new SafeServiceHandle(OpenService(manager,
                    "NgcSvc", ServiceQueryStatus), true)) {
                    if (service.IsInvalid)
                        throw Win32("OpenService(NgcSvc)");
                    var status = new ServiceStatusProcess();
                    if (!QueryServiceStatusEx(service, ScStatusProcessInfo, ref status,
                        Marshal.SizeOf(typeof(ServiceStatusProcess)), out _)) {
                        throw Win32("QueryServiceStatusEx(NgcSvc)");
                    }
                    if (status.CurrentState != ServiceRunning || status.ProcessId == 0)
                        throw new InvalidOperationException("NgcSvc is not running");
                    return checked((int)status.ProcessId);
                }
            }
        }

        static RemoteModule FindNgcSvcModule(int processId) {
            using (var snapshot = new SafeSnapshotHandle(CreateToolhelp32Snapshot(
                Th32csSnapModule | Th32csSnapModule32, (uint)processId), true)) {
                if (snapshot.IsInvalid)
                    throw Win32("CreateToolhelp32Snapshot(NgcSvc modules)");
                var module = new ModuleEntry32 {
                    Size = (uint)Marshal.SizeOf(typeof(ModuleEntry32))
                };
                if (!Module32First(snapshot, ref module))
                    throw Win32("Module32First(NgcSvc)");
                do {
                    if (string.Equals(module.Module, "ngcsvc.dll",
                        StringComparison.OrdinalIgnoreCase)) {
                        return new RemoteModule {
                            BaseAddress = unchecked((ulong)module.BaseAddress.ToInt64()),
                            Path = module.ExePath,
                        };
                    }
                } while (Module32Next(snapshot, ref module));
            }
            throw new InvalidOperationException(
                "The active NgcSvc process does not have ngcsvc.dll loaded");
        }

        static byte[] ReadBytes(SafeProcessHandle process, ulong address, int length,
            string operation) {
            EnsurePointer(address, operation);
            var buffer = new byte[length];
            if (!ReadProcessMemory(process, new IntPtr(unchecked((long)address)),
                buffer, buffer.Length, out var bytesRead)) {
                throw Win32(operation);
            }
            if (bytesRead.ToInt64() != length)
                throw new InvalidOperationException($"Short remote read for {operation}");
            return buffer;
        }

        static ulong ReadUInt64(byte[] buffer, int offset) {
            return BitConverter.ToUInt64(buffer, offset);
        }

        static string ReadModuleArchitecture(SafeProcessHandle process,
            ulong moduleBase) {
            var peHeader = ReadRemotePeHeader(process, moduleBase, 6);

            switch (BitConverter.ToUInt16(peHeader, 4)) {
                case ImageFileMachineArm64:
                    return "Arm64";
                case ImageFileMachineAmd64:
                    return "Amd64";
                default:
                    throw new PlatformNotSupportedException(
                        $"NgcSvc ticket inventory does not support ngcsvc.dll machine 0x{BitConverter.ToUInt16(peHeader, 4):X4}");
            }
        }

        static NgcPdbIdentity ReadModulePdbIdentity(SafeProcessHandle process,
            ulong moduleBase) {
            const int optionalHeaderOffset = 24;
            const int pe32PlusDataDirectoryOffset = optionalHeaderOffset + 112;
            const int debugDirectoryIndex = 6;
            const int imageDebugDirectorySize = 28;
            var peHeader = ReadRemotePeHeader(process, moduleBase,
                pe32PlusDataDirectoryOffset + ((debugDirectoryIndex + 1) * 8));
            if (BitConverter.ToUInt16(peHeader, optionalHeaderOffset) != 0x20B)
                throw new InvalidOperationException("ngcsvc.dll is not a PE32+ image");

            var dataDirectoryOffset = pe32PlusDataDirectoryOffset +
                (debugDirectoryIndex * 8);
            var debugRva = BitConverter.ToUInt32(peHeader, dataDirectoryOffset);
            var debugSize = BitConverter.ToUInt32(peHeader, dataDirectoryOffset + 4);
            if (debugRva == 0 || debugSize < imageDebugDirectorySize ||
                debugSize > 0x10000 || debugSize % imageDebugDirectorySize != 0) {
                throw new InvalidOperationException(
                    "ngcsvc.dll has an invalid debug directory");
            }

            var directories = ReadBytes(process, CheckedAdd(moduleBase, debugRva),
                checked((int)debugSize), "ReadProcessMemory(ngcsvc debug directory)");
            for (var offset = 0; offset < directories.Length;
                offset += imageDebugDirectorySize) {
                if (BitConverter.ToUInt32(directories, offset + 12) != 2)
                    continue;

                var codeViewSize = BitConverter.ToUInt32(directories, offset + 16);
                var codeViewRva = BitConverter.ToUInt32(directories, offset + 20);
                if (codeViewRva == 0 || codeViewSize < 25 || codeViewSize > 0x10000)
                    continue;
                var codeView = ReadBytes(process, CheckedAdd(moduleBase, codeViewRva),
                    checked((int)codeViewSize), "ReadProcessMemory(ngcsvc CodeView record)");
                if (BitConverter.ToUInt32(codeView, 0) != 0x53445352)
                    continue;

                var guidBytes = new byte[16];
                Buffer.BlockCopy(codeView, 4, guidBytes, 0, guidBytes.Length);
                var end = Array.IndexOf(codeView, (byte)0, 24);
                if (end < 0)
                    end = codeView.Length;
                var pdbPath = System.Text.Encoding.UTF8.GetString(codeView, 24,
                    end - 24);
                var pdbName = System.IO.Path.GetFileName(pdbPath);
                if (string.IsNullOrWhiteSpace(pdbName))
                    throw new InvalidOperationException(
                        "ngcsvc.dll CodeView record has no PDB name");
                return new NgcPdbIdentity(new Guid(guidBytes),
                    BitConverter.ToUInt32(codeView, 20), pdbName);
            }
            throw new InvalidOperationException(
                "ngcsvc.dll has no supported CodeView PDB record");
        }

        static byte[] ReadRemotePeHeader(SafeProcessHandle process,
            ulong moduleBase, int requiredLength) {
            var dosHeader = ReadBytes(process, moduleBase, 0x40,
                "ReadProcessMemory(ngcsvc DOS header)");
            if (BitConverter.ToUInt16(dosHeader, 0) != 0x5A4D)
                throw new InvalidOperationException("ngcsvc.dll has an invalid DOS header");
            var peOffset = BitConverter.ToInt32(dosHeader, 0x3C);
            if (peOffset < 0x40 || peOffset > 0x1000000)
                throw new InvalidOperationException("ngcsvc.dll has an invalid PE header offset");
            var peHeader = ReadBytes(process,
                CheckedAdd(moduleBase, checked((ulong)peOffset)), requiredLength,
                "ReadProcessMemory(ngcsvc PE header)");
            if (BitConverter.ToUInt32(peHeader, 0) != 0x00004550)
                throw new InvalidOperationException("ngcsvc.dll has an invalid PE signature");
            return peHeader;
        }

        static bool IsAlignedPointer(ulong value) {
            return value != 0 && (value & 7) == 0;
        }

        static void EnsurePointer(ulong value, string field) {
            if (!IsAlignedPointer(value))
                throw new InvalidOperationException($"Invalid remote pointer for {field}");
        }

        static ulong CheckedAdd(ulong address, ulong offset) {
            if (ulong.MaxValue - address < offset)
                throw new OverflowException("Remote NgcSvc address overflow");
            return address + offset;
        }

        static string NormalizeVersion(string fileVersion) {
            if (string.IsNullOrWhiteSpace(fileVersion))
                throw new InvalidOperationException("ngcsvc.dll has no file version");
            var text = fileVersion.Split((char[])null,
                StringSplitOptions.RemoveEmptyEntries)[0];
            if (!Version.TryParse(text, out _))
                throw new InvalidOperationException(
                    $"Could not parse ngcsvc.dll version '{fileVersion}'");
            return text;
        }

        static Win32Exception Win32(string operation) {
            return new Win32Exception(Marshal.GetLastWin32Error(), operation);
        }

        sealed class RemoteModule {
            internal ulong BaseAddress;
            internal string Path;
        }

        [StructLayout(LayoutKind.Sequential)]
        struct ServiceStatusProcess {
            internal uint ServiceType;
            internal uint CurrentState;
            internal uint ControlsAccepted;
            internal uint Win32ExitCode;
            internal uint ServiceSpecificExitCode;
            internal uint CheckPoint;
            internal uint WaitHint;
            internal uint ProcessId;
            internal uint ServiceFlags;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct ModuleEntry32 {
            internal uint Size;
            internal uint ModuleId;
            internal uint ProcessId;
            internal uint GlobalUsage;
            internal uint ProcessUsage;
            internal IntPtr BaseAddress;
            internal uint BaseSize;
            internal IntPtr ModuleHandle;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
            internal string Module;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            internal string ExePath;
        }

        sealed class SafeServiceHandle : SafeHandleZeroOrMinusOneIsInvalid {
            internal SafeServiceHandle(IntPtr handle, bool ownsHandle)
                : base(ownsHandle) {
                SetHandle(handle);
            }

            protected override bool ReleaseHandle() {
                return CloseServiceHandle(handle);
            }
        }

        sealed class SafeSnapshotHandle : SafeHandleZeroOrMinusOneIsInvalid {
            internal SafeSnapshotHandle(IntPtr handle, bool ownsHandle)
                : base(ownsHandle) {
                SetHandle(handle);
            }

            protected override bool ReleaseHandle() {
                return CloseHandle(handle);
            }
        }

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern IntPtr OpenSCManager(string machineName, string databaseName,
            uint desiredAccess);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern IntPtr OpenService(SafeServiceHandle manager, string serviceName,
            uint desiredAccess);

        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool QueryServiceStatusEx(SafeServiceHandle service, uint infoLevel,
            ref ServiceStatusProcess status, int bufferSize, out int bytesNeeded);

        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool CloseServiceHandle(IntPtr serviceHandle);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern IntPtr CreateToolhelp32Snapshot(uint flags, uint processId);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool Module32First(SafeSnapshotHandle snapshot,
            ref ModuleEntry32 moduleEntry);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool Module32Next(SafeSnapshotHandle snapshot,
            ref ModuleEntry32 moduleEntry);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern SafeProcessHandle OpenProcess(uint desiredAccess,
            bool inheritHandle, int processId);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool ReadProcessMemory(SafeProcessHandle process,
            IntPtr baseAddress, byte[] buffer, int size, out IntPtr bytesRead);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool CloseHandle(IntPtr handle);
    }
}
