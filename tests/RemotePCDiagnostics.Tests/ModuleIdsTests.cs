using System.Reflection;
using RemotePCDiagnostics.Core;

namespace RemotePCDiagnostics.Tests;

/// <summary>
/// Module ids are permanent: results, History and saved state key on them. This table is the record of every id ever shipped.
/// If one of these tests fails, an id was changed or removed by accident: put it back. A new module adds a row here; a row is never edited
/// or deleted.
/// </summary>
public class ModuleIdsTests
{
    private static readonly Dictionary<string, string> Pinned = new()
    {
        ["Osquery"] = "44bcd831-09d1-46e8-8355-289ae77c7bf0",
        ["Sensors"] = "0693da7b-093d-4f58-9e31-de22588fc0e7",
        ["CpuStress"] = "32813968-b952-417a-b5c0-53909188581d",
        ["MemoryTest"] = "cfe95422-ed12-4dde-8bdc-9fed3db3a614",
        ["DiskSpeed"] = "09250d9c-dffb-4ad5-afb8-8bdb61e35230",
        ["GpuStress"] = "ff15c281-8b03-43d3-9465-d3f5e2187bb3",
        ["NetworkTest"] = "b2383e8c-57ec-47a4-8de2-830adb3b75c3",
        ["DriveHealth"] = "6e35be79-5873-46de-b029-de1c69e05d58",
        ["Services"] = "33fea5b3-3004-4fe5-8188-1d0cb0e14c93",
        ["Programs"] = "031e7150-84b6-4d77-8788-28dccaa94246",
        ["StartupItems"] = "d2bcf647-87d6-480c-aafb-66be10f4007a",
        ["Network"] = "b20a783c-c8b2-4674-a40a-37244b1b5e02",
        ["EventLog"] = "3f767a16-4998-45dc-8883-f1f0068adfc0",
        ["Crashes"] = "31248025-232b-48ed-a0aa-b1a90fa045c0",
        ["ResourceHogs"] = "bb36465f-fcbc-4eb3-a6c9-de953345b9b0",
        ["DeviceDrivers"] = "09f626ba-8cda-4c17-a273-ad98dd9eff40",
        ["DismScanHealth"] = "350cb8c3-5dd6-431c-833c-702370d9d8da",
        ["SfcVerifyOnly"] = "aed77d8b-a41d-426c-9b0e-07ee8b9af2e1",
        ["BatteryPower"] = "f9635901-3c6c-4c69-bdc7-b4f10d0c53a0",
        ["SecurityAudit"] = "2a538099-302e-41ca-9e31-93a425bf76b3",
        ["SpeakerToMic"] = "8b37f40f-7a2e-428e-a71e-057e895e920d",
        ["MicToSpeaker"] = "670ba9f7-bd2c-4207-b13b-9a9f7262489d",
        ["Webcam"] = "243be433-599b-42e4-ad92-04346a59a292",
        ["NpuTest"] = "85ffb9ea-fb21-4189-9714-5d58f7115237",
        ["SecurityEssentials"] = "61025d7b-f5ef-4286-82ff-df9a74834b39",
        ["DiskSpace"] = "9c7c4b12-5893-4e40-8ab7-7a2e379b3601",
        ["DriveSelfTest"] = "84f91bee-422b-4ffb-baba-1665b5c2cab7",
        ["DuplicateFiles"] = "e22a8740-410a-4da5-a912-21ea7f7d195f",
        ["GpuMemory"] = "fe79a8ac-1fca-4933-9ae8-f8016d4ba216",
        ["VideoPlayback"] = "d0392e61-8686-4da4-aaa9-fb2808ed72a6",
        ["SleepWake"] = "d8665737-c11d-44ad-b1d3-72b14dcdaedd",
        ["DeveloperSetup"] = "c4e8a912-3f7b-4d61-9b5e-2e8f1a7c4d03",
        ["BiosFirmware"] = "7f3c9b2e-5d1a-4c8f-a6e0-9b4d2e1f8a3c",
        ["Sound"] = "56dea360-0bd7-4230-b072-0d54d91e90e4",
        ["WindowsMaintenance"] = "f2a4c718-9d3e-4b65-a108-7c5e3f9b2d41",
        ["OfficeAddins"] = "0f8d6c1e-3b7a-4e52-9c04-d1a65b7e2f98",
        ["SoundCheck"] = "b81b0a57-43d2-4ad4-8572-1480fbe6cf0f",
        ["DeviceSensors"] = "07dc23a6-391f-4404-8151-a59781088800",
        ["WifiConnect"] = "3f0c2b8e-5d71-4a9e-b6c4-2e8d9a7f1c35",
        ["EthernetPort"] = "6f2cda7d-0f7b-456c-a0dc-dedd9582c069",
        ["ChargerReplug"] = "6e740559-6220-4ea6-b09b-303928f1982f",
        ["DiskSurfaceScan"] = "46272fdc-6e61-4e3b-bf6f-bec95e0be7eb",
        ["Cooling"] = "adda2b29-4378-44da-b7ef-64376b0da30f",
        ["BatteryDrain"] = "32ea07c3-6c63-4453-a03e-7d778b74b308",
        ["UsbPorts"] = "b6237a7b-102a-4a68-8553-0fed276ef946",
        ["UsbPortCheck"] = "1b68970d-8ec7-45ee-bc39-bc88bca9de77",
        ["AudioDevices"] = "0541d464-e4d7-4efe-8d0a-3b8357e4110e",
        ["Displays"] = "5d0f3b6e-8a41-4c2e-9f7d-2b6a1e9c4d83",
        ["DisplayOutputCheck"] = "a3e7c912-4f6b-4d58-b0a1-7e2d9c5f8b64",
        ["FingerprintReader"] = "42df99a4-0690-4df1-b76e-f464804a733a",
        ["WindowsMemoryTest"] = "b8a7d6c5-4e3f-4120-9a8b-7c6d5e4f3a21",
        ["KeyboardTest"] = "6d70a7e1-81a6-4f0b-a1ef-61c5f2c4a101",
        ["DisplayTest"] = "6d70a7e1-81a6-4f0b-a1ef-61c5f2c4a102",
        ["PointerTest"] = "6d70a7e1-81a6-4f0b-a1ef-61c5f2c4a103",
        ["Benchmark"] = "6d70a7e1-81a6-4f0b-a1ef-61c5f2c4a104",
        ["WindowsIntegrity"] = "6d70a7e1-81a6-4f0b-a1ef-61c5f2c4a105",
        ["MemoryScan"] = "c1f0a6de-52b7-4a39-8d14-6e0b9c7a3f51",
        ["StorageScan"] = "e47b2d90-8c16-4f5a-b3e2-1a9d5c60f8b7",
    };

    [Fact]
    public void Every_built_in_id_is_pinned()
    {
        var fields = typeof(ModuleIds).GetFields(BindingFlags.Public | BindingFlags.Static).Where(f => f.FieldType == typeof(Guid)).ToList();
        Assert.Equal(Pinned.Count, fields.Count);
        foreach (var f in fields)
        {
            Assert.True(Pinned.TryGetValue(f.Name, out var expected), $"ModuleIds.{f.Name} has no pinned row; add one to this test.");
            Assert.Equal(Guid.Parse(expected), (Guid)f.GetValue(null)!);
        }
    }

    [Fact]
    public void BuiltIn_maps_every_id_to_its_slug()
    {
        Assert.Equal(Pinned.Count, ModuleIds.BuiltIn.Count);
        foreach (var (slug, id) in Pinned)
        {
            Assert.Equal(slug, ModuleIds.BuiltIn[Guid.Parse(id)]);
            Assert.Equal(Guid.Parse(id), ModuleIds.FromSlug(slug));
            Assert.Equal(Guid.Parse(id), ModuleIds.FromSlug(slug.ToLowerInvariant()));
            Assert.Equal(slug, typeof(ModuleSlugs).GetField(slug)!.GetRawConstantValue());
        }
        Assert.Null(ModuleIds.FromSlug("NoSuchModule"));
        Assert.Null(ModuleIds.FromSlug(null));
    }

    [Fact]
    public void Ids_are_unique_and_not_empty()
    {
        var all = Pinned.Values.Select(Guid.Parse).ToList();
        Assert.DoesNotContain(Guid.Empty, all);
        Assert.Equal(all.Count, all.Distinct().Count());
    }

    [Fact]
    public void Register_rejects_a_duplicate_id()
    {
        var svc = new DiagnosticsService(new ResultStore());
        var id = Guid.NewGuid();
        svc.Register(new IdModule("First", id));
        var ex = Assert.Throws<InvalidOperationException>(() => svc.Register(new IdModule("Second", id)));
        Assert.Contains("First", ex.Message);
    }

    [Fact]
    public void Register_rejects_an_empty_id()
    {
        var svc = new DiagnosticsService(new ResultStore());
        Assert.Throws<InvalidOperationException>(() => svc.Register(new IdModule("NoId", Guid.Empty)));
    }

    private sealed class IdModule(string name, Guid id) : IDiagnosticModule
    {
        public Guid Id => id;
        public string Name => name;
        public event EventHandler<DiagnosticResult>? Updated { add { } remove { } }
        public Task<ModuleAvailability> CheckAvailabilityAsync(CancellationToken ct = default) => Task.FromResult(ModuleAvailability.Available);
        public Task<DiagnosticResult> RefreshAsync(IProgress<string>? p, CancellationToken ct = default) =>
            Task.FromResult(new DiagnosticResult(name, DiagnosticStatus.Ok, "ok", DateTimeOffset.Now));
    }
}
