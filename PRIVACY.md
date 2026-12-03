# Privacy policy

> The canonical hosted version of this policy is at **[https://mcp.peakswc.com/privacy](https://mcp.peakswc.com/privacy#desktop-app)**.

Remote PC Diagnostics ("RPCD") is a Windows diagnostics and repair app. It comes as:

- the **app** (Microsoft Store package or the Setup installer),
- the optional **Agent**, a Windows service that a repair shop installs so it can reach the PC remotely,
- the **relay and Admin portal** at `mcp.peakswc.com`, run by the RPCD maintainer for repair shops.

This policy says what each part collects, where it goes and how long it is kept.

_Last updated: November 28, 2026._

## In short

- The app runs fully on your PC. It has **no telemetry, analytics or ads**, and it needs no account.
- Nothing about your PC leaves it unless you, or the repair shop you installed the Agent for, connects to a shop.
- Some checks you start contact a named outside service (listed below), which is the only data that leaves the PC for them.
- When a repair shop manages your PC, the shop decides what it collects. The maintainer only stores it on the shop's behalf.

## The app on its own

Without the Agent and without a remote session, the app reads your PC's hardware, Windows settings, event logs, drivers,
programs and similar information to show and fix problems. That information stays on the PC, in the app's local data and
log folders. You can delete it by uninstalling the app or clearing those folders.

Some tests ask Windows for permission first, and you can turn each one off in Settings > Privacy & security:

- **Location**: Windows lists nearby Wi-Fi networks only to apps allowed to use location. The Network check uses it to
  scan for Wi-Fi networks and their signal strength. The app doesn't read or keep your position.
- **Microphone**: the sound tests listen for a few seconds to check that the microphone and speakers work. The sound is played back or
  analysed in memory and not saved or sent.
- **Camera**: the webcam test shows the camera's picture and checks it in memory. No picture is saved or sent.

The app contacts these services only when the feature that needs them runs:

| Feature | Service contacted | What is sent |
|---------|-------------------|--------------|
| Check for and download updates (Setup edition and Agent) | GitHub (`api.github.com`, release downloads) | A normal web request for the latest release. No PC details. |
| Network stability / speed test | `speed.cloudflare.com` (or a server you configure), `1.1.1.1`, `8.8.8.8` | Test traffic and pings. |
| Driver checks and driver updates | Windows Update; HP, Lenovo, Dell and other PC makers' download sites | The PC model and its driver versions, to look up newer drivers. |
| Crash dump analysis | Microsoft symbol server (`msdl.microsoft.com`) | Requests for Windows symbol files. The dump stays on the PC. |
| Windows repairs (such as DISM) | Windows Update | What Windows itself sends for repairs. |
| Benchmarks you start | The public benchmark pages and downloads the test uses | Normal web requests. |
| "Ask Copilot" | `copilot.microsoft.com` | Only the text you choose to paste or send. |

Each service has its own privacy policy, for example the
[Microsoft Privacy Statement](https://privacy.microsoft.com/privacystatement) and the
[Cloudflare Privacy Policy](https://www.cloudflare.com/privacypolicy/).

## Remote sessions and the Agent

A repair shop can only reach your PC if you, or whoever installed the software, connected it to that shop: by starting a
remote session in the app, or by installing the shop's Agent.

- **Supervised sessions.** You share the link and hand over control from the session bar, and you can take it back at any
  time. The app records each session (who joined, who had control, when it ended) in the Windows event log
  **Applications and Services Logs > RemotePCDiagnostics** on your PC.
- **Unattended sessions.** If the Agent was installed in unattended mode, the shop can start a session without asking each
  time. Choosing that mode at install time is the consent.

While the Agent is installed and connected to a shop, it sends the relay:

- an ID made at install time (not a hardware ID), the PC's name, the Windows version, the signed-in Windows user name,
  the PC's time zone offset, and the Agent and app versions,
- the PC's IP address as the relay sees it,
- the results of checks, benchmarks, scheduled checks and alerts that the shop runs or schedules,
- QA certificates the shop chooses to publish (PC model, serial number and the test results).

Remote session screens pass through the relay while a session is open and are not stored.

To stop all of this, uninstall the Agent (Settings > Apps, or the app's own uninstall). The app then works on its own again.

## What the relay and Admin portal keep

For each repair shop, the relay keeps:

| Data | Kept for |
|------|----------|
| Shop accounts: names, email addresses, roles, sign-in data | Until the shop deletes the user or the shop |
| Computers: the details the Agent sends (above) | 7 days after a PC stops connecting, for the live list |
| Latest result of each check per computer | Until the shop deletes it or the computer |
| Scheduled checks and their results | 90 days |
| Alerts | 90 days |
| Health trends (scheduled metrics) | 400 days |
| Benchmark results and hardware summaries | Until the shop deletes them; only the newest runs per shop are kept |
| Published QA certificates | Until they expire or the shop deletes them |
| Webhook delivery records | 7 days |
| AI connector access records | 180 days |

Data is kept apart per shop, and only that shop's signed-in technicians can see it. It is hosted on Railway. Billing goes through Stripe, and account emails (invites, password resets) through Resend. The maintainer does
not sell this data or use it for advertising.

**AI assistants.** A shop can connect its own AI assistant to the Admin portal. Before results reach that assistant,
Windows user names, account names, the PC's name and email addresses are replaced with placeholders such as
`<user:1a2b3c>`. The assistant's provider handles what it receives under the shop's agreement with that provider.

## Who to ask

- **About a repair shop's use of your data:** ask the shop that installed the Agent or ran the session. They decide what is
  collected and can delete it.
- **About the app or the relay:** email [support@peakswc.com](mailto:support@peakswc.com), or open an issue at
  [github.com/budcribar/RemotePCDiagnostics/issues](https://github.com/budcribar/RemotePCDiagnostics/issues).
  The maintainer is [@budcribar](https://github.com/budcribar).

## Children

RPCD is a tool for PC owners and repair shops. It is not aimed at children and does not knowingly collect their data.

## Changes

Changes to this policy are made in this file, so the git history shows every past version. The date at the top is the
latest change.
