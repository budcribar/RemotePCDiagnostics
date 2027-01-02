# Simulated PC (`--simulate`)

`--simulate` makes the real RPCD app and Agent run on a Windows PC while every hardware read and every fix answers from a
simulated state instead of the PC. It is for demos, training and UI testing with no risk to the hardware.

What stays real on purpose: restarting the PC, and installing, updating or uninstalling the simulated copy itself (a per-user
install with its own computer name, such as "BUDSLAPTOP (simulated)"). Reports, QR codes and the QA certificate are generated
for real from the simulated data and stamped Simulated. Stress tests (CPU, GPU, memory, disk, video) do no real work: they
wait out their time while readings follow curves from the recording.

## Stages

1. **Build test** (this change). `SimulationMode` (Core/Simulation) is the process-wide switch, turned on once at startup.
   Real classes that reach the PC are marked `[HardwareAccess]` and never look at the switch (a build test fails if one
   does). The simulated PC registers its own classes in their place at startup, in `SimulationSetup.Apply` (app) and
   `AgentRunLoop` (the simulated Agent's `SimulatedAgentPlatform`).
2. **Fake seams** (first part done). `--simulate --simulate-recording <folder> [--simulate-name <name>] [--simulate-state <folder>]`
   works in every build (not only Debug like `RPCD_REPLAY`). `SimulationSetup.Apply` turns the switch on and puts the
   simulated PC behind the app's services. See "How it runs" below. Still to do: the 330 + 96 unlisted call sites (behind an
   interface the simulation registers its own class for, one class at a time) and more starter profiles.
3. **Simulator install, update and Agent** (done but not yet tried on a PC). See "The Simulator install" below. Still to do:
   trying update, reboot and resume on a real PC or the Azure VM.
4. **Admin** (done): Simulated badge, `simulated: true` in MCP results, reviewer PC policy.

## The Simulator install

The Simulator is its own installer (`installer/RemotePCDiagnostics.Simulator.iss`, built with
`Build-Installer.ps1 -Edition Simulator -AgentExePath <Agent exe>`), so the real Setup and the Store package are untouched.

- **Per user, no admin.** It installs the app, the Agent and the starter profiles in
  `%LOCALAPPDATA%\Programs\Remote PC Diagnostics Simulator`. Its own AppId lets it sit next to a real install.
- **Setup options.** `/NAME=<name in Admin>` defaults to "<computer name> (simulated)". The name must follow Admin's computer-name rule
  (letters, digits, spaces and `- _ . ( ' )`, at most 64 characters; `AgentSimulation.NameProblem`), or `simulate-install` refuses it, so
  Admin and its MCP tools show it exactly as typed. `/PROFILE=<folder under profiles>`
  defaults to `sample-laptop`. `/AGENTSERVER=<relay>` works as in the real Setup.
- **The simulated Agent.** `AgentRunLoop` gives it `SimulatedAgentPlatform` instead of the real platform: it reports
  the simulated name, starts the Simulator's own app as the signed-in user, and serves no admin pipe (the simulated app's
  Agent bridge is simulated). The always-on service pipe isn't started either.
- **Install.** Setup runs `Agent.exe simulate-install`. That writes the simulated PC's own `agent.json` (with a
  `simulation` section and a new machine id, never the PC's) in `<state>\agent`, and adds a Run value under HKCU so
  `Agent.exe simulate --config=<agent.json>` starts at sign-in. It also starts the Agent now.
- **Where the simulated Agent's files go.** `RPD_AGENT_CONFIG_PATH` moves all of its files into the state folder. Its
  mutexes are per user (`Local\...Simulated.<hash of the state folder>`), and so is the simulated app's, so neither one
  meets the real Agent or app.
- **What the simulated Agent leaves out.** `AgentRunLoop` doesn't compose recovery of interrupted tests, metrics, alerts,
  the app relaunch after an update (the app comes back with the next session), or the watch that removes the Agent when the real app is uninstalled.
- **Uninstall.** Uninstalling the Simulator runs `simulate-uninstall`, which removes the Run value and stops the Agent. The
  state folder stays, so a reinstall is the same computer in Admin, unless the uninstaller gets `/CLEANSTATE`.
  `uninstall_rpcd` from Admin really runs the Simulator's own uninstaller. Saved state maps to `/CLEANSTATE`. Asking to
  remove only saved state answers "Not simulated".
- **Update.** `update_rpcd` from Admin really updates the simulated PC. `SimulatedRpcdUpdater` takes the place of the real
  updater in `AgentRunLoop`. It runs the same `RpcdUpdateSession` as a real PC: the same approval, channel, version and SHA-256
  checks, against the same GitHub release. The difference is that it takes the release's
  `RemotePCDiagnostics-Simulator-Setup-<version>-win-x64.exe`, not the real Setup, and has no Agent MSI. It runs that Setup with
  `/CURRENTUSER /UPDATE` and the simulated PC's folder, name, profile and relay. `/UPDATE` keeps the PC's own consent, key and
  shop in place of the ones the Setup was built with. Setup stops the running simulated Agent by its pid file before copying
  files. Its `simulate-install` starts the new Agent, and that Agent reads the result from `<state>\updates`: success when
  the Simulator's app is on the target version, or failure from the exit code that Setup's wrapper script wrote. If Setup fails
  after stopping the Agent, it starts the old Agent again. A simulated PC whose folder or recording isn't where Setup puts
  them is refused with "Reinstall the Simulator instead".
- **Restart.** Restarting the PC is real. After sign-in the Run value starts the Agent again, so a cloud VM needs
  autologon to come back without anyone there. On Linux the Agent is a systemd user unit that starts at boot (lingering), and it brings
  the session's app back after the restart ([linux.md](linux.md#the-simulated-pcs-agent-on-linux)).
- **Linux.** The same `simulate-install` / `simulate` / `simulate-uninstall` run on Linux; how the Agent starts with the computer and how
  Admin's uninstall removes it are behind `ISimulatedPcAutostart`. The Simulator for Linux is a .deb with `rpcd-simulator-setup`.
- **CI.** The TestShop job builds the Simulator (a TestShop build that enrols in test-shop) and installs it per user with
  a loopback relay. It checks `agent.json` and the Run value. It runs Setup again with `/UPDATE` over the running Agent, and
  checks that the old Agent stopped, a new one started, and the machine id and consent stayed the same. Then it uninstalls
  with `/CLEANSTATE` and checks that everything was removed. It also builds the release's Simulator Setup, with no shop or
  key built in, which the release publishes next to the real Setup.

## How it runs

- **Reads.** The checks read the recording (`RecordReplaySwitches.UseReplay`), and every answer passes through
  `SimulationState.Transform`, which puts the fixes' changes on top.
- **Changes.** `SimulationState` keeps the changes in `simulated-changes.json` in the state folder (by default
  `%LOCALAPPDATA%\RemotePCDiagnostics\Simulated\<name>`), so they survive restarting the app or the PC.
- **Swapped at registration.** The platform registers the real classes (`WindowsPlatform` in `HostServices`), the neutral services go
  in on top (`RpcdComposition.AddRpcdApp`), and last `SimulationSetup.Apply` registers the
  simulated ones in their place: `IProcessLauncher` (every process the app starts: fixes, osquery, the security audit,
  toolchain probes), `IWmiSource`, `IRegistrySource`, `IUserEnvironmentStore` and `ICapturePrivacyStore` (kept as JSON in
  the state folder), the memory test helpers, the disk test file system, the battery drain load, `ISpeedometerRunner` (the
  browser benchmark never runs: "Not simulated"), `IAiTokensBenchmarkRunner` (the AI benchmarks are not offered), `IFingerprintSensorSource` (no fingerprint reader), `IScreenControl` (the real screens are never turned off) and the
  stress loads. A test starts from the real registrations and checks
  that nothing resolved after `Apply` is a `[HardwareAccess]` class.
- **Identity.** The simulated PC's name (`--simulate-name`) is the session's `MachineName` (top bar, Dashboard, About, QA
  certificate, report and benchmark uploads), and `IMachineEnvironment.OperatingSystem` is the recording's Windows version
  (machine.json), so a simulated PC hosted on Linux still shows Windows and never the host's name.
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
- **Stamps.** Nothing reads the simulation switch for these: the host registers an `IMachineEnvironment`
  (`LocalMachineEnvironment`, or `SimulatedMachineEnvironment` from `Apply`), and pages, the workflow and reports take
  `Simulated` from it. A Linux or Mac host registers its own. The top bar shows a red "Simulated PC" badge. The QA certificate and the client report carry a red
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

## Loading another recording from Admin

Admin can give a simulated PC another recording without anyone signing in to it. Admin sends the relay's `use_recording` command with a
one-time https link to the zip, its SHA-256 and a folder name (letters, digits, `.`, `_`, `-`). The relay sends it only to an online
simulated PC. The Agent (`SimulatedRecordingLoader`):

1. downloads the zip (at most 25 MB, no redirects) and checks the SHA-256 before it changes anything;
2. unpacks it into `<state>/recordings/<name>` (an entry outside that folder, or more than 400 MB unpacked, is refused) and needs
   `calls.json` and `machine.json` at the top;
3. saves `simulation.recording` in agent.json, closes this simulated PC's app, and starts its own loop again on the saved agent.json, so
   the hello (`simulated_recording`, the folder name) and the next app use the new recording.

When any step fails, nothing changes and the reason is in the Agent's log; Admin still sees the old name in `simulated_recording`.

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

- `[HardwareAccess]`: a real class behind an interface; the simulated PC registers its own class in its place. It must not
  look at the simulation switch (`Hardware_classes_never_look_at_the_simulation_switch`).
- `[SimulationAllowed("reason")]`: the call can't change the PC's hardware or settings (the app's own window, restarting
  the PC, the simulated copy's own folders).

Everything else must be listed in `Simulation/unguarded-hardware-calls.txt` next to the test. That list is the work left
for stage 2. It only shrinks: a new direct call fails the build until it is classified, and a line whose call was moved into a
`[HardwareAccess]` class, allowed or removed must be deleted. Lines are `kind target in Type`, one per top-level type, so moving code within a class
doesn't change the list.

Dec 5 2026 starting point: 367 lines in 87 classes outside the Host (213 native, 104 WMI, 25 process, 16 registry writes,
7 services, 2 LibreHardwareMonitor) and 96 lines in the Host.
