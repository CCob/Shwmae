
using System.Collections.Generic;
using CommandLine;
using Shwmae.VBS;

namespace Shwmae {

    public enum ESSAuthMode {
        Official = 0,
        Exploit,
        PrintForge,
    }

    public class BaseOptions {
        [Option('v', "verbose", Required = false, HelpText = "Set output to verbose messages.")]
        public bool Verbose { get; set; }

        [Option("system-dpapi", Required = false, HelpText = "Use a specific SYSTEM DPAPI key")]
        public string SystemDPAPI { get; set; }

        [Option("machine-dpapi", Required = false, HelpText = "Use a specific SYSTEM DPAPI key")]
        public string MachineDPAPI { get; set; }

        [Option("pin", Required = false, HelpText = "PIN to use for decrypting PIN protector")]
        public string PIN { get; set; }

        [Option("sid", Required = false, HelpText = "Specify a specific account SID to work with")]
        public string SID { get; set; }

        [Option("recovery-token", Required = false, HelpText = "Azure AD access token issued for client 29d9ed98-a469-4536-ade2-f981bc1d605e resource https://cred.microsoft.com/ and callback ms-appx-web://Microsoft.AAD.BrokerPlugin/DRS")]
        public string RecoveryToken { get; set; }

        [Option("recovery-blob", Required = false, HelpText = "Recovery JSON returned by 'recovery add'")]
        public string RecoveryBlob { get; set; }

        [Option("recovery-file", Required = false, HelpText = "Read recovery JSON from a file; with 'recovery add' without --ticket, write the generated JSON to this file")]
        public string RecoveryFile { get; set; }

        [Option("container-path", Required = false, HelpText = "Enumerate Windows Hello containers from a specific folder")]
        public string ContainerPath { get; set; }

        [Option("vbs-lk", Required = false, HelpText = "Hex encoded VBS local key in the format key_id:hex. Multiple keys are separated by spaces. VBS local keys can only be obtained with a suitable secure-kernel-mode debugger")]
        public IEnumerable<string> VbsLocalKey { get; set; }

        [Option("bio-key", Required = false, HelpText = "Hex encoded VBS local key in the format of key_id:hex. Multiple keys seperated by space. This can only be obtained via a VSM vulnerability or through extraction from a secure kernel debugger")]
        public string BioProtectorKey { get; set; }

        [Option("auth-mode", Required = false, HelpText = "On machines running ESS, decide which mode to access Windows Hello keys: Official (default), Exploit (CVE-2025-47969), or PrintForge (foreign-import-vulnerable SecureBio stores)", Default = ESSAuthMode.Official)]
        public ESSAuthMode AuthMode { get; set; }

        [Option("ticket", Required = false, HelpText = "Use an NgcSvc protector ticket, in decimal or 0x-prefixed hexadecimal form (sign/prt/webauthn, or a hook-duplicated transaction ticket for recovery add)")]
        public string Ticket { get; set; }

        internal NgcIsoAbi NgcIsoAbi { get; set; }
        internal NgcIsoClientTpmSupport NgcIsoClient { get; set; }    
        internal long? ParsedTicket { get; set; }
    }

    [Verb("recovery", HelpText = "Capture, add, or decrypt recovery material (use 'recovery --help' for subcommands)")]
    class RecoveryCommandOptions : BaseOptions {
    }

    [Verb("add", HelpText = "Add a recovery protector, or exercise one with supplied cache and transaction tickets")]
    class RecoveryAddOptions : BaseOptions {
        [Option("container-id", Required = false, HelpText = "Target a specific Windows Hello container GUID")]
        public string ContainerId { get; set; }

        [Option("cache-ticket", Required = false, HelpText = "Reusable NgcIso cache ticket paired with --ticket")]
        public string CacheTicket { get; set; }

        internal long? ParsedCacheTicket { get; set; }
    }

    [Verb("decrypt", HelpText = "Decrypt an Entra recovery key")]
    class RecoveryDecryptOptions : BaseOptions {
        [Option("recovery-key", Required = false, HelpText = "Provide the recovery key instead of obtaining from the recovery protector")]
        public string RecoveryKey { get; set; }

        [Option("username", Required = false, HelpText = "Entra username to obtain recovery access token")]
        public string Username { get; set; }

        [Option("password", Required = false, HelpText = " Password for Entra user")]
        public string Password { get; set; }
    }

    [Verb("hook", HelpText = "Capture cache and duplicated transaction tickets and temporarily exercise recovery-protector creation")]
    class RecoveryHookOptions : BaseOptions {
        [Option("timeout", Required = false, Default = 0,
            HelpText = "Seconds to wait for authentication; zero waits until Ctrl+C")]
        public int Timeout { get; set; }
    }

    [Verb("decrypt", HelpText = "Decrypt a VTL1 blob")]
    class DecryptOptions : BaseOptions {
        [Option("vtl1blob", Required = false, HelpText = "Base64 encoded VTL1 blob to decrypt")]
        public string VTL1Blob { get; set; }
    }

    [Verb("pulse", HelpText = "Repeatedly generate NgcIso authorization nonces for VTL1 debugging")]
    class PulseOptions : BaseOptions {
        [Option("interval", Required = false, Default = 0,
            HelpText = "Delay in milliseconds between NgcIso calls (default: no delay)")]
        public int Interval { get; set; }

        [Option("count", Required = false, Default = 0L,
            HelpText = "Number of nonces to generate; zero runs until Ctrl+C")]
        public long Count { get; set; }
    }

    [Verb("enum", isDefault:true, HelpText = "Enumerate Windows Hello protectors, keys and credentials")]
    class EnumOptions : BaseOptions {
        [Option("fetch-pdb", Required = false, HelpText = "Download and parse the matching ngcsvc PDB to resolve the ticket-cache RVA for this run")]
        public bool FetchPdb { get; set; }
    }

    [Verb("sign", HelpText = "Sign data using a Windows Hello protected certificate")]
    class SignOptions : KeyOptions {      
        [Option("data", Required = true, HelpText = "Base64 data that will be decoded and signed")]
        public string Data { get; set; }
    }

    [Verb("dump", HelpText = "Dump Windows Hello protected keys when backed by software")]
    class DumpOptions : KeyOptions {
    }

    class KeyOptions : BaseOptions {
        [Option("key-name", Required = false, HelpText = "Specify which key to work with")]
        public string KeyName { get; set; }
    }

    [Verb("prt", HelpText = "Obtain an Entra PRT and partial TGT usable with Rubeus")]
    class PrtOptions : BaseOptions {
        [Option('r', "renew", Required = false, HelpText = "Renew an existing PRT using its wrapped session key and the device transport key")]
        public bool Renew { get; set; }

        [Option("kdfv1", Required = false, HelpText = "Use the legacy KDFv1 signing algorithm instead of KDFv2", Default = false)]
        public bool KDFv1 { get; set; }

        [Option("session-key", Required = false, HelpText = "Base64URL wrapped PRT session-key blob printed by Shwmae")]
        public string SessionKey { get; set; }

        [Option("prt", Required = false, HelpText = "Existing PRT refresh token to renew")]
        public string PRT { get; set; }

        [Option("url", Required = false, HelpText = "A URL to post the resulting PRT for exfil")]
        public string URL { get; set; }
    }

    [Verb("webauthn", HelpText = "Create a webserver to proxy WebAuthn requests from an attacking host")]
    class WebAuthnOptions : BaseOptions {
        [Option('p', "port", Required = false, HelpText = "Listener port for incoming requests via the Shwmae web extension", Default=8000)]
        public int Port { get; set; }

    }
}
