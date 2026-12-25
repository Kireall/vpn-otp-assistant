using System;
using System.IO.MemoryMappedFiles;

namespace VpnOtpAssistant;

// One non-sensitive diagnostic enum in session memory. Nothing is written to
// disk, and no value from the monitoring channel authorizes any action.
internal enum Stage
{
    Idle, HelloRequested, HelloVerified, HelloDeclined, HelloUnavailable,
    WaitingForWindow, WindowNotActive, CheckingDialog, RestoringField,
    FieldNotFocused, DialogChanged, FieldOccupied, PreparingCode, Writing,
    CheckingInput, InvokingSend, Sent, Interrupted, WaitingForActivation, VpnInputPaused,
    VpnInputRestored, ProtectionUnavailable, WaitingForFreshCode
}

internal static class Flow
{
    private const string Channel = @"Local\VpnOtpAssistant.LastStep.v1";
    private static MemoryMappedFile? buffer;
    private static MemoryMappedViewAccessor? state;

    internal static void Start()
    {
        try
        {
            buffer = MemoryMappedFile.CreateNew(Channel, 4);
            state = buffer.CreateViewAccessor(0, 4);
            Record(Stage.Idle);
        }
        catch { /* Optional diagnostics must not prevent normal operation. */ }
    }
    internal static void Record(Stage value)
    {
        try { state?.Write(0, (int)value); } catch { }
    }
    internal static string Last()
    {
        try
        {
            using var file = MemoryMappedFile.OpenExisting(Channel, MemoryMappedFileRights.Read);
            using var reader = file.CreateViewAccessor(0, 4, MemoryMappedFileAccess.Read);
            var value = (Stage)reader.ReadInt32(0);
            return Enum.IsDefined(value) ? value.ToString() : "Unknown";
        }
        catch { return "Unavailable"; }
    }
}
