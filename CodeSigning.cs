using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

namespace VpnOtpAssistant;

// Authenticode's policy provider handles signature validity, OS trust and
// timestamps. Read the publisher from the certificate it actually validated.
internal static class CodeSigning
{
    [StructLayout(LayoutKind.Sequential)]
    private struct FileSubject
    {
        public uint Size;
        public IntPtr Path, File, KnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TrustData
    {
        public uint Size;
        public IntPtr Policy, Sip;
        public uint Ui, RevocationChecks, Choice;
        public IntPtr Subject;
        public uint Action;
        public IntPtr State, Url;
        public uint Flags, UiContext;
        public IntPtr SignatureSettings;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProviderCertPrefix
    {
        public uint Size;
        public IntPtr CertContext;
    }

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern int WinVerifyTrust(IntPtr owner, ref Guid policy, ref TrustData data);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern IntPtr WTHelperProvDataFromStateData(IntPtr state);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern IntPtr WTHelperGetProvSignerFromChain(IntPtr provider, uint index, int counterSigner, uint counterIndex);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern IntPtr WTHelperGetProvCertFromChain(IntPtr signer, uint index);

    internal static bool OpenVpnPublisher(X500DistinguishedName subject)
    {
        // The organization registration number identifies the publisher,
        // not this particular certificate. Certificate/key rotation is fine.
        string? organization = null, country = null, registration = null;
        foreach (var rdn in subject.EnumerateRelativeDistinguishedNames())
        {
            if (rdn.HasMultipleElements) return false;
            switch (rdn.GetSingleElementType().Value)
            {
                case "2.5.4.10":
                    if (organization != null) return false;
                    organization = rdn.GetSingleElementValue();
                    break;
                case "2.5.4.6":
                    if (country != null) return false;
                    country = rdn.GetSingleElementValue();
                    break;
                case "2.5.4.5":
                    if (registration != null) return false;
                    registration = rdn.GetSingleElementValue();
                    break;
            }
        }
        return string.Equals(organization, "OpenVPN Inc.", StringComparison.OrdinalIgnoreCase)
            && country == "US" && registration == "3761256";
    }

    internal static bool Verify(FileStream stream, out int status) => VerifySignedBy(stream, OpenVpnPublisher, out status);

    internal static bool VerifyGitCredentialManager(FileStream stream) =>
        VerifySignedBy(stream, subject =>
        {
            string? org = null, country = null;
            foreach (var attr in subject.EnumerateRelativeDistinguishedNames())
            {
                if (attr.HasMultipleElements) return false;
                if (attr.GetSingleElementType().Value == "2.5.4.10")
                {
                    if (org != null) return false;
                    org = attr.GetSingleElementValue();
                }
                if (attr.GetSingleElementType().Value == "2.5.4.6") country = attr.GetSingleElementValue();
            }
            return country == "US" && org is "GitHub" or "GitHub, Inc." or "GitHub Inc.";
        }, out _);

    private static bool VerifySignedBy(FileStream stream, Func<X500DistinguishedName, bool> publisher, out int status)
    {
        status = -1;
        Guid policy = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE"); // WINTRUST_ACTION_GENERIC_VERIFY_V2
        var file = new FileSubject
        {
            Size = (uint)Marshal.SizeOf<FileSubject>(),
            File = stream.SafeFileHandle.DangerousGetHandle(),
            Path = Marshal.StringToCoTaskMemUni(stream.Name)
        };
        var trust = new TrustData
        {
            Size = (uint)Marshal.SizeOf<TrustData>(),
            Ui = 2, // WTD_UI_NONE
            Choice = 1, // WTD_CHOICE_FILE
            Action = 1, // WTD_STATEACTION_VERIFY
            RevocationChecks = 1,
            Flags = 0x1000 | 0x2000 | 0x80 // cached URL retrieval, disallow MD2/MD4, revocation except root
        };
        bool called = false;
        try
        {
            trust.Subject = Marshal.AllocHGlobal((int)file.Size);
            Marshal.StructureToPtr(file, trust.Subject, false);
            called = true;
            status = WinVerifyTrust(new IntPtr(-1), ref policy, ref trust);
            if (status != 0 || trust.State == IntPtr.Zero) return false;
            var provider = WTHelperProvDataFromStateData(trust.State);
            if (provider == IntPtr.Zero) return false;
            var signer = WTHelperGetProvSignerFromChain(provider, 0, 0, 0);
            if (signer == IntPtr.Zero) return false;
            var cert = WTHelperGetProvCertFromChain(signer, 0);
            if (cert == IntPtr.Zero) return false;
            var entry = Marshal.PtrToStructure<ProviderCertPrefix>(cert);
            if (entry.Size < Marshal.SizeOf<ProviderCertPrefix>() || entry.CertContext == IntPtr.Zero) return false;
            using var leaf = new X509Certificate2(entry.CertContext);
            return publisher(leaf.SubjectName);
        }
        finally
        {
            if (called)
            {
                trust.Action = 2; // WTD_STATEACTION_CLOSE
                WinVerifyTrust(new IntPtr(-1), ref policy, ref trust);
            }
            Marshal.FreeHGlobal(trust.Subject);
            Marshal.FreeCoTaskMem(file.Path);
            GC.KeepAlive(stream);
        }
    }
}
