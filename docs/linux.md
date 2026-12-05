# RPCD on Linux (and later macOS)

`src/RemotePCDiagnostics.Host.Unix` is the app's host for Linux and macOS: the same pages and checks as the Windows app, in a
RemoteBlazorWebView Photino window (WebKitGTK on Linux, WKWebView on macOS) or served to a browser through the relay.

Today it runs only a **simulated PC** (`--simulate`, see [simulation.md](simulation.md)): the first use is a cheap Linux server that
shows a simulated Windows PC to reviewers and in demos. Real Linux checks are a later product.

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

## Running it

Needs the .NET 11 runtime, `libwebkit2gtk-4.1-0` and `libnotify4`. On a server with no display, run it under Xvfb.

```bash
# Local window
RemotePCDiagnostics --simulate --simulate-recording <recording folder> --simulate-name "LAB-3 (simulated)"

# Served to a browser through a relay (the same switches as the Windows app)
RemotePCDiagnostics --simulate --simulate-recording <folder> --simulate-name "LAB-3 (simulated)" -u=https://relay.example -i=<session guid>

# Headless server
Xvfb :99 & DISPLAY=:99 WEBKIT_DISABLE_COMPOSITING_MODE=1 RemotePCDiagnostics --simulate ...
```

Exit codes: 2 for bad switches or no `--simulate`, 3 when a copy for that name is already running.

## Building

The Photino package with the Linux fixes (RemoteBlazorWebView PR 146) is pinned apart from the WPF packages in `Directory.Build.props`:
`RbwvUnixVersion` (11.0.0.2) and `RbwvUnixSourceCommit`. Until 11.0.0.2 is on nuget.org, build against RemoteBlazorWebView source at
that commit, cloned next to this repo (`../RemoteBlazorWebView`, JS bundle built):

```bash
dotnet build src/RemotePCDiagnostics.Host.Unix -r linux-x64 --self-contained false -p:UseRbwvSource=true
```

The project is not in the `.sln` files, so the Windows CI never needs the 11.0.0.2 package. The CI job **Linux/macOS host** (`unix-host`
in `ci.yml`) builds it for `linux-x64` and `osx-arm64` (build only: there is no Mac code yet) and runs `UnixPlatformTests` (every
bundled module and every page's injected service resolves on a simulated Unix PC) and `RpcdCompositionTests`.

## Checked on Ubuntu (Dec 5 2026)

Under Xvfb with the HP-8CBE recording: the Dashboard shows the simulated PC with its recorded hardware and Windows version; Run all
finished 22 checks (13 pass, 6 warnings, 3 failures). The failures come from the simulation, not Linux: USB ports and presence sensors
are not in that older recording, and Large files & folders scans the real disk (`C:\` does not exist). A browser joined the same app
through a local relay (HTTPS) and saw the same pages.

## Not done yet

- The simulated Agent on Linux (systemd unit, a real restart, install and uninstall as package scripts): stage 4.
- Large files, duplicate files and other disk scans read the real file system; a simulated PC needs a simulated one.
- Real Linux checks (the Linux product), the Mac port.
