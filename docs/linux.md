# RPCD on Linux (and later macOS)

`src/RemotePCDiagnostics.Host.Unix` is the app's host for Linux and macOS: the same pages and checks as the Windows app, in a
RemoteBlazorWebView Photino window (WebKitGTK on Linux, WKWebView on macOS) or served to a browser through the relay.

It runs a **simulated PC** (`--simulate`, see [simulation.md](simulation.md)), the first use being a cheap Linux server that shows a
simulated Windows PC to reviewers and in demos, and, on Linux, the **real computer it runs on** (no `--simulate`; see
[Checking a real Linux PC](#checking-a-real-linux-pc)). macOS still needs `--simulate`. The Agent runs on Linux for simulated PCs only
(see [The simulated PC's Agent on Linux](#the-simulated-pcs-agent-on-linux)).

## How it is put together

- `RpcdComposition.AddRpcdApp` (project `RemotePCDiagnostics.Composition`, net11.0) registers the app; a platform registers what only it
  can do. Windows: `WindowsPlatform` in the Windows Host. Linux and macOS: `UnixPlatform` (`Composition/Unix`).
- `UnixPlatform` registers the platform contract (`RpcdPlatformContract.Required`) plus what the bundled modules need. Where there is no
  Linux version yet it registers a `UnixStandIns.No*` class that answers "Not available on this computer yet." There is no Agent
  (`NoAgent`). In `--simulate` mode the simulation replaces most of these anyway (`SimulationSetup.Apply`).
- Folders come from one place, `UnixFolders`. No Linux path appears anywhere else in shared code:

  | | Linux (XDG) | macOS |
  |---|---|---|
  | Config | `$XDG_CONFIG_HOME/RemotePCDiagnostics` (`~/.config/…`) | `~/Library/Preferences/RemotePCDiagnostics` |
  | Data (reports, modules) | `$XDG_DATA_HOME/RemotePCDiagnostics` (`~/.local/share/…`) | `~/Library/Application Support/RemotePCDiagnostics` |
  | State (simulated PCs) | `$XDG_STATE_HOME/RemotePCDiagnostics` (`~/.local/state/…`) | `…/Application Support/RemotePCDiagnostics/state` |
  | Logs | `<state>/logs/RemotePCDiagnostics.log` | `~/Library/Logs/RemotePCDiagnostics` |
  | Runtime (lock) | `$XDG_RUNTIME_DIR/RemotePCDiagnostics`, else `/tmp/RemotePCDiagnostics-<user>` | `$TMPDIR/RemotePCDiagnostics-<user>` |

- One copy per simulated PC name: `SingleInstanceLock` holds an exclusive lock (flock) on `<runtime>/<name>.lock`. The system drops it
  when the process ends, crash included, so a stale file never blocks a new copy. Several simulated PCs with different names can run side
  by side.
- A simulated PC's state (its changes, events) defaults to `<state>/simulated/<name>`, so it survives restarts.
- Platform enum: `PlatformKind` is `Windows | Linux | MacOS`. Shared non-Windows code is named Unix, not Linux, to keep a Mac port cheap.

## Checking a real Linux PC

Every check keeps one name and id on every platform (Admin, the AI technician, History and reports address it the same way). On a real
Linux PC (`UnixPlatform`, Kind Linux, not reading a recording) a check runs in one of three ways, chosen in `Linux/Checks/LinuxChecks.cs`:

1. **The Windows check over Linux readers** (`LinuxChecks.OverLinuxReaders`): the check's code is shared and only its reader interface
   gets a Linux implementation, registered by `AddLinuxReaders` (`Linux/LinuxReaders.cs`) in place of the WMI one:

   | Check | Interface | Linux reader reads |
   |---|---|---|
   | Hardware inventory (Osquery) | `IHardwareInventorySource` | `/sys/class/dmi/id`, `/proc/cpuinfo`, `/proc/meminfo`, `/sys/block`, drm + `lspci -mm`, `/sys/class/net` |
   | Battery & power | `IBatteryPowerSource` | `/sys/class/power_supply`, `powerprofilesctl` or `/sys/firmware/acpi/platform_profile` |
   | Drive health | `IDriveSource` | `udisksctl dump` (SMART without root), hwmon temps, volumes from `/proc/self/mounts` |
   | Resource hogs | `IResourceHogsSource` | `/proc/<pid>/stat`, `status`, `io`, `/proc/meminfo` (swap as the page file) |
   | Network | `INetworkSource` | `/sys/class/net`, `ip -j addr/route`, resolv.conf |
   | Sensors | `ISensorProvider` | `/sys/class/hwmon` (coretemp, k10temp, nvme, drivetemp) |

2. **Its own Linux version** (`LinuxChecks.OwnVersions`, classes `Linux*Check : LinuxCheck`) where the Windows check is about
   Windows itself:

   | Check | Linux version reads |
   |---|---|
   | Error log (EventLog) | `journalctl --priority 0..3` over 7 days; kernel and system cards; repeats grouped (numbers folded) |
   | Crashes | `coredumpctl list --json=short`, `/var/crash/*.crash`, kernel panics/oopses/lockups/MCEs/GPU hangs from `journalctl --dmesg` |
   | Services | `systemctl list-units --state=failed` (system and `--user`) |
   | Programs | `/etc/os-release`, `apt list --upgradable` or `dnf check-update` (security flagged), `/var/run/reboot-required`, apt history |
   | Device drivers | PCI devices of classes that need a driver but have none, firmware load failures this boot |
   | Security basics | ufw/firewalld/nftables, unattended-upgrades/dnf-automatic, LUKS root (through LVM), Secure Boot efivar, AppArmor/SELinux |
   | Sleep & wake | `/sys/power/mem_sleep` and `state`, systemd-sleep journal entries (failed sleeps), `/proc/acpi/wakeup` |

3. **Not on Linux yet**: every other built-in check is a `NotOnThisPlatformModule`, hidden like a check for hardware the PC lacks
   (`IHardwareGatedModule`, never present): not on the Checks page, in list_checks, Quick checks or profiles. An MCP call that names one
   gets `unknown_check` with a message saying why (`HiddenChecks.Why`: "Sound isn't available on Linux yet…"; for absent hardware,
   "…doesn't have the hardware this check tests").

Cases 2 and 3 go through `PluginRegistrar.StandIn` (`IRpcdPlatform.StandInFor`), so the Windows module is never constructed and nothing
it needs has to be registered. Nothing reads as root: the journal needs the user in the `adm` group (the check says so when it saw only
the user's own entries); `udisksctl` gives SMART through polkit. Tools run through `SystemCommandRunner`, files through
`LinuxSystemFiles`, whose root folder lets the tests (`LinuxReadersTests`, `LinuxChecksTests`) use sample `/sys` and `/proc` trees.

Simulation and replay (`--simulate`, `RPCD_REPLAY`) keep the Windows readers and checks, because the recordings are of Windows
(`RpcdPlatformContext.ReadsRecording`).

## Windows and Linux side by side (Dec 10 2026)

Every built-in check, stress test, interactive test and benchmark, and how it runs on a real Linux PC. "Shared" means the Windows module
runs unchanged over a Linux reader; "Linux version" means a `Linux*Check` with the same id, card ids and OK/Check/Problem wording.

| Check | Windows | Linux | Linux reads |
|---|---|---|---|
| Hardware inventory, Sensors, Battery & power, Drive health, Resource hogs | WMI, LibreHardwareMonitor | Shared | `/sys`, `/proc`, `udisksctl` (see above) |
| Network (incl. Wi-Fi config) | WMI, `netsh` | Shared | `/sys/class/net`, `ip -j`; adapter hardware card from `LinuxNicHardwareSource` (new) |
| Error log, Crashes (incl. blue screens), Services, Programs, Device drivers, Security basics, Sleep & wake | Event log, WER, SCM, WMI | Linux version | journal, coredumpctl, systemd, apt/dnf, sysfs |
| Sound, USB ports, BIOS & firmware, Video playback, GPU memory, Surface scan, Drive self-test | WMI, Media Foundation, vendor tools | Linux version | PipeWire/PulseAudio or ALSA, the USB tree in sysfs, DMI and `fwupdmgr`, VA-API and `ffmpeg`, `/sys/class/drm`, sampled block-device reads, `smartctl` |
| Displays & video outputs | DisplayConfig, EDID, System log 4101 | Linux version (new) | drm connectors and EDID; GPU hangs/resets from `journalctl --dmesg` as Display 4101 events |
| Startup apps & bloatware | Run keys, Startup folders, tasks, services | Windows only | |
| CPU, memory, GPU stress; cooling; network speed | | Shared | |
| Disk speed | Unbuffered + write-through | Shared (improved) | `O_DIRECT` so the page cache doesn't inflate results; a test folder the user can write on every mount |
| Disk space, Duplicate files, NPU test | | Shared | |
| Speaker → mic, Sound check, Webcam, Wi-Fi connect, USB port test, Display output test | | Shared over Linux I/O | |
| Mic → speaker | WASAPI, live | Shared (new) | Recorded then played back (PipeWire/ALSA can't loop live reliably through the tools) |
| Audio devices | WASAPI | Shared (new) | `LinuxAudioStateSource` |
| Charger replug | `GetSystemPowerStatus` | Shared (new) | `/sys/class/power_supply` through `LinuxPowerLineSource` |
| Ethernet port | Interface table, broadcasts | Shared (new) | sysfs link, counters and DHCP leases (`LinuxEthernetPortIo`); on a loopback plug Linux picks no address, so frames go out from the port's IPv6 link-local address |
| Benchmarks: idle CPU and paging, memory in use, background processes, disk response, start-up time, CPU speed cap, free space, startup apps, scheduled tasks | PDH, WMI, Diagnostics-Performance log | Linux (new) | `/proc/stat`, `/proc/vmstat`, `/proc/meminfo`, `/proc/<pid>/stat`, systemd "Startup finished" journal entries, cpufreq, XDG autostart, `systemctl list-timers` (`LinuxBenchmarkProbes`) |
| Benchmarks: program start, Speedometer, C# build | Windows programs, Edge, .NET SDK | Not on Linux yet | They time Windows programs and tools |
| Device sensors (accelerometer, light, lid) | Windows Sensor API | Not on Linux yet | Needs an IIO reader and a lid/switch reader in place of WMI |
| Battery drain | Agent's sleep study | Not on Linux yet | Needs Agent verbs to measure drain asleep |
| Developer setup | Dev Drive, Defender, toolchains | Not on Linux yet | Windows-specific |
| DISM, SFC, Windows maintenance | | Never | Windows only (`WindowsOnlyModuleIds`) |

## Running it

Needs the .NET 11 runtime, `libwebkit2gtk-4.1-0` and `libnotify4`. On a server with no display, run it under Xvfb.

```bash
# Local window
RemotePCDiagnostics.Host --simulate --simulate-recording <recording folder> --simulate-name "LAB-3 (simulated)"

# Served to a browser through a relay (the same switches as the Windows app)
RemotePCDiagnostics.Host --simulate --simulate-recording <folder> --simulate-name "LAB-3 (simulated)" -u=https://relay.example -i=<session guid>
# (Normally the simulated PC's Agent starts it this way when Admin starts a session.)

# Headless server
Xvfb :99 & DISPLAY=:99 WEBKIT_DISABLE_COMPOSITING_MODE=1 RemotePCDiagnostics.Host --simulate ...
```

Exit codes: 2 for bad switches (or no `--simulate` on macOS), 3 when a copy for that name is already running.

## Building

The Photino package with the Linux fixes (RemoteBlazorWebView PR 146) is pinned apart from the WPF packages in `Directory.Build.props`:
`RbwvUnixVersion` (11.0.1.1, on nuget.org):

```bash
dotnet build src/RemotePCDiagnostics.Host.Unix -r linux-x64 --self-contained false
```

To try RemoteBlazorWebView changes before they are published, clone it next to this repo (`../RemoteBlazorWebView`, JS bundle built)
and add `-p:UseRbwvSource=true -p:GeneratePackageOnBuild=false`.

The project is not in the `.sln` files, so the Windows CI never needs the Photino package. The CI job **Linux/macOS host** (`unix-host`
in `ci.yml`) builds it for `linux-x64` and `osx-arm64` (build only: there is no Mac code yet) and runs `UnixPlatformTests` (every
bundled module and every page's injected service resolves on a simulated Unix PC) and `RpcdCompositionTests`.

## Checked on Ubuntu (Dec 5 2026)

Under Xvfb with the HP-8CBE recording: the Dashboard shows the simulated PC with its recorded hardware and Windows version; Run all
finished 22 checks (13 pass, 6 warnings, 3 failures). The failures come from the simulation, not Linux: USB ports and presence sensors
are not in that older recording, and Large files & folders scans the real disk (`C:\` does not exist). A browser joined the same app
through a local relay (HTTPS) and saw the same pages.

## The simulated PC's Agent on Linux

The same Agent (`RemotePCDiagnostics.Agent`, net11.0) runs on Linux for simulated PCs only: `simulate-install`, `simulate` and
`simulate-uninstall`; every other command answers that it runs only on Windows.

- **Platform.** `UnixAgentPlatform` gives the status reads (no root, no Linux paths). `SimulatedAgentPlatform` wraps it as on Windows. Admin
  shows the simulated PC's name and the **recording's** Windows version, never the server's own OS (both Agents now do this).
- **Starting with the computer** is behind `ISimulatedPcAutostart`: a Run value on Windows (`WindowsRunValueAutostart`), a systemd **user**
  unit on Linux (`SystemdUserAutostart`). macOS (launchd) is not written yet (`NoAutostart`).
  - The unit is `~/.config/systemd/user/rpcd-simulated-<name>.service`. Its ExecStart is
    `RemotePCDiagnostics.Agent simulate --config=<agent.json>`. When the installing session has no display it also sets
    `RPD_XVFB_RUN=<path of xvfb-run>`, and the Agent then starts the app as
    `xvfb-run -a -s "-screen 0 1600x1000x24 -nolisten tcp" RemotePCDiagnostics.Host ...`: a virtual display exists only while a session is
    open and closes with the app. (Wrapping the whole Agent kept an idle ~65 MB Xvfb per simulated PC; on a 1 GB VM with three PCs that was
    a fifth of the memory.) It sets `WEBKIT_DISABLE_COMPOSITING_MODE=1` and uses `Restart=on-failure`.
  - It starts at boot with nobody signed in only when the user has lingering on (`loginctl enable-linger`). `rpcd-simulator-setup` turns
    that on; `simulate-install` says so when it is off.
  - Without systemd for the user (a container), `simulate-install` says it won't start with the computer and starts the Agent directly.
- **One Agent per simulated PC.** On Windows a `Local\` mutex. On Linux and macOS an exclusive lock on `<state>/agent/agent.lock`
  (`SimulatedAgentInstance`), because .NET scopes a `Local\` mutex to the Unix session: two copies of one PC both ran and took turns on the relay.
- **Restart is real.** The workflow's restart runs `shutdown -r now` (or `+N` minutes). The package's polkit rule
  (`/usr/share/polkit-1/rules.d/49-rpcd-simulator.rules`) lets the group `rpcd-simulator` reboot without a password; nothing else.
  - Before restarting, the app saves its session's restart command line (plus `--workflow`) in its Agent's folder (`AppRelaunchFile`,
    `pending-app-relaunch.json`, next to the agent.json that `RPD_AGENT_CONFIG_PATH` names).
  - After boot, systemd starts the Agent. The Agent starts the app again in the same session with its `--simulate` switches, and follows it
    as a session. The request must be under 30 minutes old and a session restart for the Agent's own relay. `--workflow` is the only switch
    it may add.
- **The relay's Restart button** (and the unresponsive-UI watchdog) restarts the app, not the PC. The new copy needs its own Xvfb, which only
  the Agent can give it, so the app saves its restart command line in the Agent's folder (`UnixAppRestart`, same `AppRelaunchFile`) and exits
  with code 75 (`AppRelaunchFile.RestartExitCode`). The Agent then starts the new copy in the same session (request at most 2 minutes old)
  and follows it, so the session stays open.
- **One app per PC.** All simulated PCs on a server run the same `/opt` app, so an Agent counts only the app whose command line names its own
  `--simulate-state` folder (read from `/proc/<pid>/cmdline`). Without that, Admin showed "App running locally" on every PC while one was open.
- **Uninstall from Admin** (`uninstall_rpcd`) runs `systemd-run --user --collect RemotePCDiagnostics.Agent simulate-uninstall --config=...`
  (`--remove-saved-state` for saved state). The uninstall runs outside the Agent's own unit, so stopping the unit doesn't kill it.
  `simulate-uninstall` disables and stops the unit, deletes it, and stops the Agent. Like Windows, it waits while the app is open.

## The app package for Linux PCs (.deb)

`installer/linux/build-app-deb.sh [linux-x64|linux-arm64] [output folder] [dotnet publish options]` builds
`remotepcdiagnostics_<version>_<arch>.deb`, the real app that checks the PC it runs on (see [Checking a real Linux PC](#checking-a-real-linux-pc)):

- The app goes self-contained into `/opt/remotepcdiagnostics`; `/usr/bin/remotepcdiagnostics` starts it, and a menu entry
  (`remotepcdiagnostics.desktop`) with the app's icon puts it in the applications menu.
- It depends on `libwebkit2gtk-4.1-0` and `libnotify4`, and recommends the tools some checks read (`udisks2`, `pciutils`, `iproute2`,
  `iputils-ping`, `systemd`). Without one, that check says what it couldn't read.
- The Agent is in the package too (`/opt/remotepcdiagnostics/RemotePCDiagnostics.Agent`) but not enrolled until `install` runs (see
  [The Agent on a Linux PC](#the-agent-on-a-linux-pc)). No simulated PCs, no sudo or polkit rules: it can be installed next to the
  Simulator package.
- CI (unix-host) builds it for linux-x64 and linux-arm64 (artifacts `RemotePCDiagnostics-Linux-x64` / `-arm64`), and every release
  carries `RemotePCDiagnostics-<version>-linux-x64.deb` and `-linux-arm64.deb` with their `.sha256`. Admin's Linux download buttons
  (platform admins only for now) hand out these.

```bash
sudo apt install ./RemotePCDiagnostics-1.4.0-linux-x64.deb
remotepcdiagnostics          # or Remote PC Diagnostics in the applications menu
```

Not yet: the checks listed as not on Linux yet.

## The Agent on a Linux PC

Like Windows, the Agent is a root service and the app never runs as root. Bud chose this design on Dec 9, 2026.

- **Enroll:** `sudo /opt/remotepcdiagnostics/RemotePCDiagnostics.Agent install --server=https://relay.peakswc.com:34544 --key=<shop key>`
  (or Admin's admin-only *Linux — enroll script (.sh)*, which downloads the release's package, checks its SHA-256, installs it and runs
  this). agent.json goes to `/var/lib/remotepcdiagnostics` (0600); the unit is `/etc/systemd/system/remotepcdiagnostics-agent.service`
  (`ExecStart=… run`, `Restart=on-failure`, `KillMode=process` so a restart doesn't close the app). `status` and `uninstall` as on Windows;
  `apt remove remotepcdiagnostics` uninstalls the service (prerm), `apt purge` also deletes `/var/lib/remotepcdiagnostics`.
- **Sessions:** `LinuxAgentPlatform` finds the person at the computer's own screen with `loginctl` (a graphical, local, active session;
  not the login screen's greeter, not ssh), reads their desktop's variables (DISPLAY/WAYLAND_DISPLAY, XAUTHORITY, DBUS_SESSION_BUS_ADDRESS,
  XDG_RUNTIME_DIR…) from one of their processes in `/proc`, and starts the app as them with `runuser -u <user> -- env … RemotePCDiagnostics.Host`.
  Consent asks with zenity (or kdialog) on their desktop; lock and idle come from logind's LockedHint/IdleSinceHint; power from
  `/sys/class/power_supply`. With nobody signed in at the screen, a session is refused, as on Windows ("Nobody is signed in at this
  computer"): the app is never started on the login screen's greeter.
- **Updates and uninstall from Admin:** `LinuxRpcdUpdater` installs the release's `RemotePCDiagnostics-<version>-linux-<arch>.deb` (never the
  Simulator's) after the same release, approval, version and SHA-256 checks as Windows. apt runs in its own unit (`systemd-run --unit=remotepcdiagnostics-update`)
  because the package restarts the Agent; the next Agent finishes the update from apt's exit code. `uninstall_rpcd` runs `apt-get remove`
  (`purge` with saved state) the same way. Removing only the app is refused: the app and the Agent are one package. The app already open
  in the desktop keeps the old version until it is started again.
- **The app's Agent connection:** the root Agent serves `/run/remotepcdiagnostics/agent.sock` (mode 0666), Windows' service pipe as a Unix
  socket. Each client is checked by SO_PEERCRED: it must be `/opt/remotepcdiagnostics/RemotePCDiagnostics.Host`, run by the person at the
  desktop. Members of sudo/admin/wheel get repairs; anyone else only reads, as a standard Windows user does. The app checks that root
  serves the socket.
- **Fixes through the Agent:** `systemctl restart -- <unit>.service` (Services: Restart on a failed system service) and `ufw --force enable`
  (Security: Turn on). Nothing else is on the Linux allowlist.
- **Alerts:** free space per local disk, RAM and swap in use, battery and power, and a pending restart (`/var/run/reboot-required`), in
  `/var/lib/remotepcdiagnostics/state`. Events come from the systemd journal instead of Windows' logs (`LinuxJournalAlerts`): every
  minute the Agent reads `journalctl -o json --priority=0..4` since the last entry it saw (at most a day back) and raises the same alert
  kinds as Windows:

  | Journal line | Alert |
  |---|---|
  | kernel `I/O error, dev sda, …` (not loop/sr/fd/zram/ram), smartd `Currently unreadable` / `Offline uncorrectable` | disk_errors (critical after 3 in a day) |
  | smartd `FAILED SMART self-check` | smart_failure |
  | kernel `EXT4-fs error (device …)`, `BTRFS error/critical (device …)`, `XFS (…): … corruption` | fs_corruption |
  | kernel `Out of memory: Killed process N (name)` | low_memory (and the levels are read at once) |
  | kernel `temperature above threshold`, `critical temperature reached` | overheating |
  | systemd-coredump `Process N (name) of user U dumped core.` | app_crash (warning after repeats) |
  | systemd `apt-daily-upgrade/apt-daily/unattended-upgrades/dnf-automatic/packagekit.service: Failed with result …` | update_failed |
  | the previous boot's last lines have no `Journal stopped` / `Reached target … Power-Off/Reboot/Shutdown` | unexpected_shutdown (+ battery_failing when it was on battery over 10% and not suspended) |

  The previous boot is only known with a persistent journal (`/var/log/journal`, Ubuntu's default). Scheduled metrics use
  `LinuxMetricsProbes`.
- **Tested in a container** (no systemd): the install wrote agent.json and the unit; the app launched in an Xvfb desktop as the user;
  the socket served it and rejected another program; the pending-restart alert opened. Journal alerts were checked against a real
  journald (`Live_journal_raises_alerts`, `RPD_LIVE_LINUX_JOURNAL=1`). Not yet on a real systemd PC.

## The Simulator package (.deb)

`installer/linux/build-deb.sh [linux-x64|linux-arm64] [output folder] [dotnet publish options]` builds
`remotepcdiagnostics-simulator_<version>_<arch>.deb`:

- The app and the Agent go self-contained into `/opt/remotepcdiagnostics-simulator`.
- It installs `/usr/sbin/rpcd-simulator-setup` and the polkit rule.
- It depends on `libwebkit2gtk-4.1-0`, `libnotify4`, `xvfb`, `xauth`, polkit and systemd.
- The CI job builds it for linux-x64 and linux-arm64 (both cross-published from the x64 runner) and uploads them as
  `RemotePCDiagnostics-Simulator-linux-x64` and `RemotePCDiagnostics-Simulator-linux-arm64`.

```bash
sudo apt install ./remotepcdiagnostics-simulator_1.4.0_amd64.deb
# Each simulated PC belongs to an ordinary user (here demo), whose Agent unit starts at boot:
sudo rpcd-simulator-setup add demo --recording=/home/demo/recordings/HP-8CBE-20261126-0831 --name="LAB-3 (simulated)" \
    --server=https://<relay> --key=<enrollment key> [--group=<shop>]
sudo rpcd-simulator-setup list
sudo rpcd-simulator-setup remove demo "<agent.json from list>" [--remove-saved-state]
sudo apt remove remotepcdiagnostics-simulator   # prerm removes every simulated PC it added (their saved state stays)
```

`add` does the following:
- puts the user in `rpcd-simulator`
- turns on lingering
- runs `simulate-install` as that user, with that user's systemd session
- records the PC in `/var/lib/remotepcdiagnostics-simulator/pcs`

The recording folder must be readable by the user.

### Iterating on the VM

Push a branch commit with `[linux-only]` in its message: CI skips the Windows TestShop build and runs only the Linux job, which uploads
the .debs as the artifacts `RemotePCDiagnostics-Simulator-linux-x64` and `-linux-arm64`. `Update-RpcdLinuxVmFromCi -Branch <branch>` (in the VM script,
on a PC with `gh`) downloads it from the newest green run, checks its `.sha256`, and installs it on the VM; postinst restarts the Agents.

### Updates from Admin (`update_rpcd`)

The release carries `RemotePCDiagnostics-Simulator-<version>-linux-x64.deb` and `-linux-arm64.deb`, each with its `.sha256` (CI job unix-host; the release job checks it
like the Windows files). A Linux simulated PC's Agent (`SimulatedRpcdUpdater`, `SimulatorPackage.LinuxDeb`) picks the file for its own architecture, downloads it
and checks its SHA-256 like any update. A .deb has no Authenticode signature, so the publisher pin doesn't apply to it. The package is
root's and the Agents run as ordinary users, so:

- The package installs `/etc/sudoers.d/rpcd-simulator`: the group `rpcd-simulator` may run
  `/opt/remotepcdiagnostics-simulator/RemotePCDiagnostics.Agent simulator-package-update *` as root, and nothing else (postinst drops the
  file if `visudo -c` rejects it).
- Root's step (`LinuxSimulatorPackage`) trusts only the official release:
  - the URL must be the GitHub release and the name the Simulator package's; the checksum must be that URL + `.sha256`;
  - the user's file is copied (not if it is a link) into root's `/var/lib/remotepcdiagnostics-simulator/update`, mode 0600, and checked
    against the `.sha256` it fetches itself;
  - a release older than the installed one is refused.
- apt runs in its own unit (`systemd-run --unit=rpcd-simulator-update`, one fixed name) and writes its exit code to `update/exit-code`.
  apt waits up to 5 minutes for the dpkg lock (`-o DPkg::Lock::Timeout=300`).
- Updating several simulated PCs at once (update_rpcd by tags) is safe: root's step holds `/var/lib/remotepcdiagnostics-simulator/update.lock`
  while it checks and starts apt. A request that finds the unit running with the same package joins it (returns at once and reads the same
  exit code); one for a different package answers busy (exit 15). Before, each request emptied `update/` (deleting the other's package
  mid-install) and parallel apt-gets failed on the dpkg lock.
- On an upgrade or reinstall, postinst runs `rpcd-simulator-setup restart-all`, which restarts every simulated PC's Agent unit. That
  includes the Agent that asked, so open sessions close. The new Agent reports the new version (success), or reads apt's exit code.
- One update updates every simulated PC on the computer (they share /opt). Updating another PC to the same build answers "already up to date".

Checked in an Ubuntu 24.04 container (no systemd as PID 1, so the unit was written but not started):
- package install
- `add` for a new user
- online in a local relay as "DEMO-1 (simulated)" with Windows 10.0.26300
- the unit's own ExecStart (xvfb-run) under that user: a session from the relay started the app, Ready
- later, with the app-only display: idle Agent and no Xvfb; a session started xvfb-run + Xvfb + the app (Ready); ending it closed all three
- `apt remove` removed the PC

Separately, with the Agent from a build folder:
- the resume after a "restart" brought the app back in the saved session with `--workflow`
- Admin's uninstall removed the Agent, its unit and its folder, and the PC went offline

Not yet run on a real systemd machine or Azure VM: lingering, a real reboot, polkit.

## Not done yet

- The first real run on a systemd Linux VM (lingering at boot, `shutdown -r` through polkit, `systemd-run` uninstall).
- macOS autostart (launchd) behind `ISimulatedPcAutostart`.
- A signed apt repository (updates come from the GitHub release, see Updates from Admin); an arm64 .deb in CI.
- A simulated PC's Agent keeps its default folder in `~/.local/share/RemotePCDiagnostics/Simulated` (Agent.Core), not the host's
  `UnixFolders` state folder; the Agent always passes it to the app, so they agree.
- Large files & folders replays the recording's file scan (recorder kind `largefiles`, made by RpcdRecorder since Dec 2026) through
  `SimulatedLargeFiles`: a delete only takes the file off the list (kept in `deleted-large-files.json` in the simulated PC's folder),
  frees its size on the recorded drive and survives a restart. A recording without a scan, and Duplicate files, say "Not simulated"
  (`NotSimulatedModule`), so they never read the server's disk.
- The remaining checks on real Linux PCs (see Windows and Linux side by side), the Mac port.

### Azure B2ats_v2 (Ubuntu 24.04, Dec 5)

Three simulated PCs (`rpcd-simulator-setup add`, users rpcdsim1-3) on a 1 GB VM (836 MB usable, 2 GB swap): the units ran with lingering on,
each idle Agent ~110 MB and (before the app-only display) each Xvfb ~65 MB; 365 MB stayed available.
