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
2. **Fake seams** (first part done). `--simulate --simulate-recording <folder> [--simulate-name <name>] [--simulate-state <folder>]`
   works in every build (not only Debug like `RPCD_REPLAY`). `SimulationSetup.Apply` turns the switch on and puts the
   simulated PC behind the app's services. See "How it runs" below. Still to do: the 330 + 96 unguarded call sites (the registry, service and helper writers, the browser benchmark and the battery drain shutdown are guarded now), the
   the memory, disk speed and battery drain loads, and starter profiles.
3. Per-user simulated install and Agent with no admin; real reboot, update and uninstall.
4. Admin: Simulated badge, `simulated: true` in MCP results, reviewer PC policy.

## How it runs

- **Reads.** The checks read the recording (`RecordReplaySwitches.UseReplay`), and every answer passes through
  `SimulationState.Transform`, which puts the fixes' changes on top.
- **Changes.** `SimulationState` keeps the changes in `simulated-changes.json` in the state folder (by default
  `%LOCALAPPDATA%\RemotePCDiagnostics\Simulated\<name>`), so they survive restarting the app or the PC.
- **Commands.** Commands from fixes go to `SimulatedProcessLauncher`, which starts no process:
  - A command listed in `fix-effects.json` (in the recording folder or the state folder) answers as listed and records its
    row edits. It is matched by tool file name plus the exact argument list, never a pattern. An undo command names the
    effect it takes off with `undoes`.
  - Any other command gets its recorded answer.
  - Anything else is a gap (`SimulationGaps`) and answers "Not simulated on this PC".
- **Agent scripts.** The Agent's own scripts (Security, HP battery, and so on) go to the same launcher as tool `agent`, with
  the script name as the first argument, so fix-effects.json covers them too (for example `"tool": "agent", "args":
  ["security_apply", "pua"]`). The sample laptop's `fix-effects.json` turns PUA blocking and network protection on and
  back off.
- **The Agent.** `SimulatedAgentBridge` is always connected and has no rights. Elevated commands go to the same launcher,
  Agent WMI goes to the simulated state, and Agent state files live in `<state>/agent-state`. Other Agent operations keep
  their "not connected" default.
- **Stress.** CPU stress (`SimulatedCpuWorkload`), GPU stress (`SimulatedGpuDeviceFactory`, 64 values per dispatch) and
  the cooling load do no real work, so a cloud VM never pays for CPU or GPU time.
- **Memory, disk and battery tests.** The memory test helper is not started (`SimulatedMemTestHelperLauncher` reports a clean
  run over the test's time) and Windows Memory Diagnostic, which restarts the PC, is never opened (it's logged as a gap).
  The disk speed test writes no file: `SimulatedDiskTestFileSystem` keeps the test file in memory (a page in the test's own
  pattern is kept as 3 words) and paces I/O to a mid-range SSD with sleeps, so the data is still checked. The battery drain
  load does nothing. The graphics memory, video playback and NPU tests say there is nothing to test for now.
- **Event log and History.** The app's events go to `events.jsonl` in the state folder (`SimulatedEventLog`), not the
  Windows Event Log, and History reads its results from there. The real PC's log and History stay untouched, and the
  simulated PC's History survives a restart or reboot.
- **Stamps.** The top bar shows a red "Simulated PC" badge. The QA certificate and the client report carry a red
  "SIMULATED PC: not a real computer" stamp, the certificate id starts with `SIM-`, the QR text starts with `RPD-QA-SIM|`
  (or the verification link ends with `&sim=1`), and the published snapshot JSON has `"simulated": true`.

A row edit sets columns on matching rows:

```json
[
  { "id": "wuauserv-auto", "tool": "sc.exe", "args": ["config", "wuauserv", "start=", "auto"],
    "stdOut": "[SC] ChangeServiceConfig SUCCESS",
    "edits": [ { "kind": "wmi", "queryContains": "win32_service",
                 "where": { "Name": "wuauserv" }, "set": { "StartMode": "Auto" } } ] },
  { "id": "wuauserv-manual", "tool": "sc.exe", "args": ["config", "wuauserv", "start=", "demand"], "undoes": "wuauserv-auto" }
]
```

Only columns a row already has are set, and a number or boolean stays one.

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
