# Record and replay testing

Each PC answers the checks a little differently. Record and replay tests run the checks against the raw answers real PCs gave, so a
change that breaks one make or model shows up in the tests rather than on that PC.

## Recording a PC

On the PC, from an administrator prompt (the app reads WMI through the Agent, which runs as administrator; nothing is changed):

```
dotnet run --project tools/RpcdRecorder -c Release -- --out <folder> [--osquery <path to osqueryi.exe>] [--note "text"]
```

It writes `<folder>/<product id>-<date>/` with:

- `machine.json`: which PC (the BIOS product identifier, make, model, SKU, board, BIOS, Windows build, app version).
- `calls.json`: every answer the checks got, in order (WMI rows, registry values, osquery and command output).
- `scrub-report.txt`: what was replaced before saving.

Since v9 it also records Security Center's antivirus list and a few WMI reads meant to fail (`ErrorProbes`: a class, a namespace and a
property that don't exist), so the fault-injection tests answer with the errors that PC's WMI really gives.

Since v10 it also records what the Agent itself reads for its alerts (the watched System and Application events of the last 30 days, free
space on each fixed drive, memory commit charge and power: `IAlertReadings`) and one security audit run as the Agent makes it (HardeningKitty's
output and report: `SecurityAuditRecording`). `AgentAlertsReplayTests` and `SecurityAuditReplayTests` replay them, with each reading broken
in turn. The audit takes a few minutes, and needs HardeningKitty: the installed app's copy, one next to the recorder, or `--hardeningkitty`.

The PC name, user names and serial numbers are replaced with placeholders (`<pc:…>`, `<user:…>`, `<serial:…>`) before the files are
written, and so is the SMBIOS UUID. Even so, a recording lists the PC's hardware and software, so real recordings stay out of this public
repo: they are kept in the private Admin repo under `test-data/rpcd-recordings`. Point `RPD_RECORDINGS_DIR` at that folder.

## Recording and replaying in the app

Two environment variables do the same in the real app, without the recorder tool:

- `RPCD_LOG=<folder>` records what the checks read from this PC (WMI through the Agent, the registry, Store packages, Security Center's
  antivirus list, the audio state and the tools the checks run) while the app runs. It saves a scrubbed recording folder
  (`<product id>-<start time>`, with `machine.json`, `calls.json` and `scrub-report.txt`) under that folder every 10 seconds while new
  answers arrive, and when the app exits. Checks behave exactly as without it. Use it to capture a problem a person sees, then replay it.
- `RPCD_REPLAY=<recording folder>` (Debug builds only) makes the checks read that recording instead of this PC, so you can see another
  PC's results, or a recording made with `RPCD_LOG`, in the real pages. `RPCD_LOG` is ignored while replaying.

## Record the checks (from Admin)

The app's sources are always wrapped by a recorder that keeps nothing until it is turned on. Admin's **Record the checks** (button, or
the `record_checks` MCP tool) opens a session and gives the app a one-time upload link (Checks page, settings drawer, `checks-record-link`
and `checks-record`). The app then turns the recorder on, runs Run all (no stress or interactive tests, no fixes), turns it off, scrubs
the recording and uploads it as a zip straight to Admin (retried on network and server errors, not when Admin refuses the link).

Such a recording also holds:

- `Check` on every answer: the check that asked it. Run all runs checks at the same time and they share questions, so replay gives each
  check its own answers in the order it got them. Answers without a check (older recordings) are given in recorded order, as before.
- The admin tools the Agent runs for the app (wevtutil, tpmtool, powercfg...), kept like the tools the app runs itself, so a replay (which
  has no Agent) answers them. Uptime is asked of WMI too, though the app shows the tick count's.
- `results/<check>.json`: what each check showed, in the snapshot form, with every value the scrubber replaced in the answers replaced
  by the same placeholder wherever it shows (`RecordingScrubber.Result`; the results' own field names aren't used)
  (`RecordedResults.Normalize`). Replaying Run all on the recording with the same app version must give the same results
  (`RecordedResults.AsSaved`); `RecordChecksTests` proves it.
- `machine.json` keeps the app version. When a check changes later and asks something it never asked when recorded,
  `RecordingReplay.ChecksNewerThanRecording` names it: record the PC again rather than compare its old result. No per-check version
  numbers are kept by hand.

Not covered yet: fixes (never recorded or replayed), the crash dump folders (read from disk), and the clock
(replayed events are compared with today's date, and finished checks still write history to this PC's Event Log).

## Running the tests

The tests in `tests/RemotePCDiagnostics.Tests/Replay` run every recording in `Replay/Recordings` (hand-made samples) and, when it is set,
every recording under `RPD_RECORDINGS_DIR`. For each one they check:

- **Snapshot:** the check's result matches `snapshots/<Check>.json` in the recording's folder. On a difference the new result is
  written as `.received.json`; rerun with `RPD_ACCEPT_SNAPSHOTS=1` to approve it.
- **Parity:** while a check moves from osquery or PowerShell to WMI, the capture records both, and the old and new code must agree. It
  compares what a technician would see: each card's level and headline and its rows. The processor's load and current clock
  change from second to second, so the hardware inventory leaves those out.
- **Damaged answers:** each answer the check asks for is broken one at a time (fails, times out, empty, garbage, each value missing,
  null, zero, negative, 0xFFFFFFFF, huge or garbage). The check must not crash, show nonsense numbers, or call something good without a
  reading. Long lists (services, drivers, programs) have values broken in their first three rows only.
- **Known failures:** a recording edited to a known bad state must give the known verdict: a worn battery, power saver, a stopped automatic
  service, a Device Manager error, no Windows update in 90 days, an unsigned driver, a failed memory read. An app or driver made old shows
  its old version (nothing flags age yet). The edits (`SetWmi`, `SetRows`, `AddWmiRow`, `FailWmi`) work on any recording, so troubleshooting
  replays can start from a real PC in a known bad state.

A question the recording doesn't hold fails the snapshot test: the check now asks something new, so record the PC again.

A check whose answers a recording doesn't hold (a recording made before the recorder knew it) skips its tests on that recording.

## What is recorded

| Check | New path (Setup edition) | Old path (Store edition without an Agent) |
| --- | --- | --- |
| Battery & power plan | WMI | osquery, powercfg |
| Drive health | WMI (Storage namespace) | PowerShell `Get-PhysicalDisk`, osquery |
| Hardware inventory | WMI (`Win32_ComputerSystem`, `Win32_Processor`, `Win32_PhysicalMemory`, …) | osquery |
| Services | WMI (`Win32_Service`) | osquery |
| Device Manager & drivers | WMI (`Win32_PnPEntity`, `Win32_PnPSignedDriver`) | PowerShell, osquery |
| Programs & updates | WMI (`Win32_OperatingSystem`, `Win32_QuickFixEngineering`), the registry's Uninstall keys, Store apps from Windows' package API, the browsers' settings files (`IBrowserSource`, kept as one JSON answer, `RecordedCall.BrowsersKind`, profile names replaced; a recording without it shows no browser cards) | osquery (the browser cards are the same) |
| Network (adapters, IP configuration) | WMI (`Win32_NetworkAdapter`, `MSFT_NetAdapterStatisticsSettingData`, `Win32_NetworkAdapterConfiguration`), the registry (DNS set by hand, proxy) | osquery `interface_details`, PowerShell (`Get-NetAdapterStatistics`, `Get-NetIPConfiguration`) |
| Security essentials | WMI (Defender, Security Center, BitLocker, firewall profiles, `Win32_LogicalDisk`), the registry (Secure Boot, firmware type, edition, policies), tpmtool | PowerShell probe, tpmtool |
| Resource hogs & uptime | WMI (`Win32_OperatingSystem`, `Win32_Process`, `Win32_PhysicalMemory`, `Win32_PageFileUsage`), Fast Startup from the registry, Microsoft Defender's event log | osquery, PowerShell |
| Crashes & unexpected restarts | The event logs (wevtutil), the dump files from WMI (`CIM_DataFile`, `Win32_Directory`), the graphics drivers from `Win32_PnPSignedDriver` | The event logs (wevtutil), the dump folders listed by the app, osquery `drivers` |
| Windows error log | The event logs (wevtutil) | The same |
| Sleep, wake & standby drain | powercfg, the System log (wevtutil), the battery report (`powercfg /batteryreport`, kept by name) | The same |
| Battery drain & runtime test | WMI (`BatteryStatus` with voltage, `BatteryFullChargedCapacity`, `Win32_Battery`) for each 30 s reading; the Agent's `battery_drain_power` answers are not recorded (unit tests use a fake Agent and battery for the pass, warn, fail, pause and shut-off paths) | Without the Agent: Skipped, Needs the Agent |
| USB ports & devices | The USB tree (`IUsbTreeSource`, kept as one JSON answer, `RecordedCall.UsbKind`, recorder v11 on), the System log (wevtutil), the PC maker's BIOS settings (WMI through the Agent) and the maker from the registry | None (the same readers; without the Agent the BIOS card says "Needs the Agent") |
| Displays & video outputs | The display configuration (`IDisplaySource`, kept as one JSON answer, `RecordedCall.DisplayKind`; the monitor serial in it is scrubbed), the System log (wevtutil), the PC maker's BIOS settings (WMI through the Agent) and the maker from the registry | None (the same readers; without the Agent the BIOS card says "Needs the Agent") |
| Startup apps & bloatware | The Run, RunOnce and StartupApproved keys (every value), the Startup folders and programs (`IStartupFilesSource`, kept as one JSON answer, `RecordedCall.StartupKind`), and the tasks, services and processes from WMI/the Agent. Recordings made before this check have none |
| Sound | Core Audio (`IAudioStateSource`, kept as one JSON answer, `RecordedCall.AudioKind`), WMI (`Win32_Service`, `Win32_PnPEntity`, `Win32_PnPSignedDriver` for MEDIA, `BatteryStaticData`), the registry (microphone privacy, mono audio) | None (no Store edition fallback; without Core Audio its device cards say they couldn't be read) |
| Windows boot memory test (Memory test page) | The Agent's `memory_diagnostic` answers (`status`, `schedule`, `cancel`, `clear`), kept as JSON (`RecordedCall.MemoryDiagnosticKind`), and the System log's MemoryDiagnostics-Results events (wevtutil) | Without the Agent: the last result from the System log, scheduling shows Needs the Agent |
| Disk surface scan | The disk list from WMI (`MSFT_PhysicalDisk`, the same answer as Drive health), and each answer the Agent gave to `disk_read_scan` (start, every status, stop) as JSON (`RecordedCall.DiskScanKind`) | None: without the Agent the scan is Skipped ("Needs the Agent") |
| Drive self-test | The Agent's `drive_selftest` answers (`list`, `status`, `start`, `abort`), kept as JSON with the drive's raw SMART data and self-test log in hex (`RecordedCall.SelfTestKind`, one answer per request and disk, replayed in order so a run's polls advance). No serial number is read | None (Needs the Agent: Skipped) |
| Graphics memory (VRAM) test | The graphics chips and their memory budgets, each allocation, and every dispatch that found wrong words or lost the device (`RecordedCall.GpuMemoryKind`, keyed by chip, block and dispatch number). Clean dispatches aren't kept: replay answers them as clean | None (it reads no WMI; with no graphics chip it is Not available) |
| Cooling test | One sample a second (CPU temperature, the CPU's Tj max, CPU load, fastest fan) from `ICoolingSource`, kept in order as JSON (`RecordedCall.CoolingKind`, query `sample`), and the Agent's `cooling_modes` answers (`list`, `set windows|maker ID`, `restore`) keyed by request. The CPU load itself is not replayed | Thermal modes Skipped (Needs the Agent); the sensor part runs |
| Video playback test | The clip, each stream's decoder, its first 2000 samples with how long each took to decode and how the stream ended (driver reset, decoder failure), the GPU engine loads, the process CPU times and the media sessions (`RecordedCall.VideoKind`, `VideoPlaybackKeys`). Replay waits as long as each frame took, then loops the samples; a stream not in the recording plays stream 1's | None (it reads no WMI; without a decoder it is Not supported) |
| Motion, light & presence sensors | The Sensor API answer (`IDeviceSensorSource`, kept as one JSON answer, `RecordedCall.DeviceSensorsKind`), `Win32_PnPEntity` for sensor devices (WMI) | The Store edition reads `Win32_PnPEntity` as the signed-in user; with no answer the Sensor drivers card says "Needs the Agent" |

The event log checks are built at the time the PC was recorded, in UTC (`ReportClock`, `FixedClock`), so "in the last 7 days" and the
times shown stay the same wherever and whenever the tests run. The battery report is a file powercfg writes under a new name each run, so it
is kept as a file answer (`RecordedCall.FileKind`) under a fixed name; its serial number and the PC's name are replaced like any other.
The app's recorder keeps it too (`IProcessCallRecorder.ReadFile`), so a recording made from Admin has it; one without it skips the
Sleep & wake snapshot.
The legacy dump lists are kept the same way, as JSON. Event messages are kept as Windows wrote them, with the PC's and users' names
replaced, which is one more reason real recordings stay in the private Admin repo.

Sound endpoints on Bluetooth are named after the headset, which people often name after themselves, so the scrubber replaces their names
(`<bluetooth:…>`). Device instance paths of Bluetooth and USB devices (`DeviceID`, `InstanceId`) hold a MAC address or serial and are
replaced too, with the same placeholder wherever the same path appears. MAC addresses in command output (`netsh`, `getmac`) get a
placeholder as well; all-zero and all-ones addresses stay.

The Network check (`INetworkSource`) is recorded without `netsh wlan` and the network event logs, whose answers hold the Wi-Fi network's name
and its router's address, and offline: the reachability probes and the DNS speed comparison ask the live network, so they aren't replayed.

## Readers and editions

Each check reads through an interface (`IBatteryPowerSource`, `IDriveSource`, `IHardwareInventorySource`, `IServiceSource`,
`IDeviceDriverSource`, `IProgramsSource`, `ISecurityEssentialsSource`, `IResourceHogsSource`, `ICrashDumpSource`), so a build carries only the
readers it uses:

- The Setup edition (the default build) reads WMI through the Agent (`AgentWmiSource`), never in the app. Run out of process (in the module
  host), a module asks the app for its WMI (the `wmi.query` capability), and the app asks the Agent. The registry keys Programs reads, and the
  signed-in user's Store apps (`PackageManager`), need no administrator rights, so the app reads them itself (`packages.list` out of process).
  Programs lists only the apps among the packages: no frameworks, language resources or parts of Windows. The crash dump folders are for
  administrators only, so Crashes lists them through the Agent too, and takes its graphics drivers from the drivers reader.
- The Store edition (`-p:RpcdEdition=Store`) may run without an Agent. It also ships `RemotePCDiagnostics.Legacy` (osquery, powercfg,
  PowerShell, all as a standard user) and uses it whenever no Agent is connected.

The recorder runs both, and the replay tests compare them on every recording, so the Store edition's readers stay checked against real PCs.

## Fault injection on the real pages

[fault-injection.md](fault-injection.md) runs the real pages on a recording (tools/RpcdReplayHost), breaks the answers one at a time while
Playwright drives them, and checks every page copes.
