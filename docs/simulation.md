# Simulated PC (`--simulate`)

`--simulate` makes the real RPCD app and Agent run on a Windows PC while every hardware read and every fix answers from a
simulated state instead of the PC. It is for demos, training and UI testing with no risk to the hardware.

What stays real on purpose: restarting the PC, and installing, updating or uninstalling the simulated copy itself (a per-user
install with its own computer name, such as "BUDSLAPTOP (simulated)"). Reports, QR codes and the QA certificate are generated
for real from the simulated data and stamped Simulated. Stress tests (CPU, GPU, memory, disk, video) do no real work: they
wait out their time while readings follow curves from the recording.

## Stages

1. **Guard and build test** (this change). `SimulationMode` (Core/Simulation) is the process-wide switch.
   `SimulationMode.ThrowIfSimulating` throws `SimulatedPcException` from classes marked `[HardwareAccess]`. The central
   seams are guarded already: `SystemProcessLauncher`, `SystemWmiSource` and `SystemRegistrySource`. Nothing turns the
   switch on yet.
2. Fake seams in Release builds: the simulated state (recording plus an overlay of changes), fix effects, no-op stress.
3. Per-user simulated install and Agent with no admin; real reboot, update and uninstall.
4. Admin: Simulated badge, `simulated: true` in MCP results, reviewer PC policy.

## The build test

`HardwareCallScannerTests` (RemotePCDiagnostics.Tests) and `HostHardwareCallScannerTests` (RemotePCDiagnostics.Host.Tests,
Windows) read every RPCD assembly with Mono.Cecil. They list each direct call to Windows or the hardware:

| Kind | What counts |
| --- | --- |
| `native` | a `DllImport` / `LibraryImport` declaration |
| `process` | `Process.Start` |
| `wmi` | any `System.Management` or `Microsoft.Management.Infrastructure` type |
| `registry-write` | `RegistryKey.SetValue`, `DeleteValue`, `CreateSubKey`, `DeleteSubKey`, `DeleteSubKeyTree` |
| `service` | `ServiceController.Start`, `Stop`, `Pause`, `Continue`, `ExecuteCommand` |
| `lhm` | creating a LibreHardwareMonitor object |

A call is accepted when its class (or an outer class) is marked:

- `[HardwareAccess]`: the class calls `SimulationMode.ThrowIfSimulating("what it was about to do")` before it reads or
  changes the PC.
- `[SimulationAllowed("reason")]`: the call can't change the PC's hardware or settings (the app's own window, restarting
  the PC, the simulated copy's own folders).

Everything else must be listed in `Simulation/unguarded-hardware-calls.txt` next to the test. That list is the work left
for stage 2. It only shrinks: a new direct call fails the build until it is classified, and a line whose call was guarded,
allowed or removed must be deleted. Lines are `kind target in Type`, one per top-level type, so moving code within a class
doesn't change the list.

Dec 5 2026 starting point: 367 lines in 87 classes outside the Host (213 native, 104 WMI, 25 process, 16 registry writes,
7 services, 2 LibreHardwareMonitor) and 96 lines in the Host.
