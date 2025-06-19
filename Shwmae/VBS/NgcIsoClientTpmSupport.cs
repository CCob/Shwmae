using System;
using System.Collections.Generic;
using System.Threading;
using NtCoreLib.Ndr.Marshal;
using Tpm2Lib;

namespace Shwmae.VBS {
    internal class NgcIsoClientTpmSupport : NgcIsoClient {

        readonly Dictionary<long, byte[]> pendingResponses = new Dictionary<long, byte[]>();
        readonly object responsesLock = new object();
        readonly TbsDevice tbsDevice = new TbsDevice();
        long nextResponseId;
        readonly bool debug;
        readonly NgcIsoAbi resolvedAbi;

        CommandModifier defaultModifer = new CommandModifier() {
            ActiveLocality = 0,
            ActivePriority = TBS_COMMAND_PRIORITY.NORMAL
        };

        public NgcIsoClientTpmSupport(bool debug = false, NgcIsoAbi abi = null) : base(abi) {
            this.debug = debug;
            resolvedAbi = abi ?? NgcIsoAbi.LoadSystem();
            tbsDevice.Connect();
        }

        _Unmarshal_Helper SendReceiveDynamic(string operation, _Marshal_Helper marshal) {
            return new _Unmarshal_Helper(
                SendReceiveTransport(resolvedAbi.GetOperationNumber(operation), marshal));
        }

        internal int AddExistingContainer(Guid id, int trustLevel, out NdrContextHandle context) {
            var marshal = new _Marshal_Helper(CreateMarshalBuffer());
            marshal.WriteGuid(id);
            marshal.WriteInt32(trustLevel);
            var unmarshal = SendReceiveDynamic("s_NgcIsoAddExistingContainer", marshal);
            try {
                context = unmarshal.ReadContextHandle();
                return unmarshal.ReadInt32();
            } finally {
                unmarshal.Dispose();
            }
        }

        internal int OpenContainerBuffer(NdrContextHandle container, NdrEnum16 type,
            byte[] selector, out int size, out NdrContextHandle buffer) {
            var marshal = new _Marshal_Helper(CreateMarshalBuffer());
            marshal.WriteContextHandle(container);
            marshal.WriteEnum16(type);
            marshal.WriteInt32(selector?.Length ?? 0);
            marshal.WriteReferent(selector, new Action<byte[], long>(marshal.Write_33), selector?.Length ?? 0);
            var unmarshal = SendReceiveDynamic("s_NgcIsoContainerOpenBuffer", marshal);
            try {
                size = unmarshal.ReadInt32();
                buffer = unmarshal.ReadContextHandle();
                return unmarshal.ReadInt32();
            } finally {
                unmarshal.Dispose();
            }
        }

        internal int ExportBuffer(NdrContextHandle buffer, int size, out byte[] data,
            out int transferred, out int remaining) {
            var marshal = new _Marshal_Helper(CreateMarshalBuffer());
            marshal.WriteContextHandle(buffer);
            marshal.WriteInt32(size);
            var unmarshal = SendReceiveDynamic("s_NgcIsoExportData", marshal);
            try {
                data = unmarshal.Read_31();
                transferred = unmarshal.ReadInt32();
                remaining = unmarshal.ReadInt32();
                return unmarshal.ReadInt32();
            } finally {
                unmarshal.Dispose();
            }
        }

        internal int RemoveProtector(NdrContextHandle container, NdrEnum16 type) {
            var marshal = new _Marshal_Helper(CreateMarshalBuffer());
            marshal.WriteContextHandle(container);
            marshal.WriteEnum16(type);
            var unmarshal = SendReceiveDynamic("s_NgcIsoRemoveProtector", marshal);
            try {
                return unmarshal.ReadInt32();
            } finally {
                unmarshal.Dispose();
            }
        }

        public long TbsHandle() {
            return (long)tbsDevice.GetHandle(UIntPtr.Zero);
        }

        public TbsDevice Device() {
            return tbsDevice;
        }

        protected override INdrMarshalBuffer ReceiveSendCallback(int procNum,
            INdrUnmarshalBuffer ndrBuffer) {
            if (procNum != 3) {
                return base.ReceiveSendCallback(procNum, ndrBuffer);
            }

            // The fourth callback is an optional TPM velocity query. The
            // Windows client clears its output and reports it as unsupported.
            var unmarshal = new _Unmarshal_Helper(ndrBuffer);
            try {
                unmarshal.ReadInt32();
                var marshal = new _Marshal_Helper(CreateMarshalBuffer());
                marshal.WriteInt32(0);
                marshal.WriteInt32(120); // ERROR_CALL_NOT_IMPLEMENTED
                return marshal;
            } finally {
                unmarshal.Dispose();
            }
        }

        protected override int c_NgcIsoTpmGetResponseCallback(ref long tbsHandle, long response_ptr, int total_size, int offset, ref byte[] buffer, ref int buffer_size) {
            if (total_size < 0 || offset < 0 || buffer_size < 0 || offset > total_size) {
                return 0x57;
            }

            lock (responsesLock) {
                if (!pendingResponses.TryGetValue(response_ptr, out var response) ||
                    total_size > response.Length || offset > response.Length) {
                    return 0x57;
                }

                var copySize = Math.Min(buffer_size, total_size - offset);
                if (copySize > 0 && (buffer == null || buffer.Length < copySize)) {
                    return 0x57;
                }

                if (copySize > 0) {
                    Array.Copy(response, offset, buffer, 0, copySize);
                }
                buffer_size = copySize;

                if (offset + copySize >= total_size) {
                    pendingResponses.Remove(response_ptr);
                }

                tbsHandle = TbsHandle();
                return 0;
            }
        }

        void SetResponse(byte[] response, ref int response_size, out long response_ptr) {
            response_size = response.Length;
            lock (responsesLock) {
                do {
                    response_ptr = Interlocked.Increment(ref nextResponseId);
                } while (response_ptr == 0 || pendingResponses.ContainsKey(response_ptr));
                pendingResponses.Add(response_ptr, response);
            }
        }

        protected override int c_NgcIsoTpmSubmitCommandCallback(ref long tbs_handle, byte[] cmd, int cmd_len, ref int response_size, out long response_ptr) {

            CrackedCommand cracked_cmd = null;

            if (debug) {
                cracked_cmd = CommandProcessor.CrackCommand(cmd);

                try {
                    Console.WriteLine(CommandProcessor.ParseCommand(cmd));
                } catch (TssException e) {
                    Console.WriteLine(cmd.Hex());
                    Console.WriteLine(e);
                }
            }

            tbsDevice.DispatchCommand(defaultModifer, cmd, out var response);

            if (debug) {
                try {
                    Console.WriteLine(CommandProcessor.ParseResponse(cracked_cmd.Header.CommandCode.ToString(), response));
                } catch (TssException e) {
                    Console.WriteLine(e);
                }
            }

            SetResponse(response, ref response_size, out response_ptr);
            tbs_handle = TbsHandle();
            return 0;
        }
    }
}
