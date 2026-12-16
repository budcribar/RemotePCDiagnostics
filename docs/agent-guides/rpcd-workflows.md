# RPCD browser workflows

Use this guide for the RPCD technician UI. Start in Remote Web View Admin, select the authorized computer, and open its session. Admin account roles govern access to the session. Once in RPCD, use the controls present on the running build. Hardware, Windows privileges, installed modules, and session control can affect availability independently of the Admin role.

Confirm the shop and computer in the header. A second browser can show results while another viewer holds control. For an action, confirm that this viewer is in control, and let the current operator hand control over through the normal UI. Reopen the session from Admin if the link redirects to sign-in or becomes stale. After reconnecting, inspect the existing run before clicking again.

## Dashboard and Checks

After navigating, wait for the expected `data-rpcd-page`. After choosing a Checks row, wait for the `checks-run-one` button whose `data-check-id` matches that check. The preceding check can remain visible while the mirror catches up. Record the old result ID before clicking. Accept a fresh result only after a new `data-run-id` appears, `data-result-run-id` matches it, and `data-result-source` is `current`. A warning is a completed diagnostic outcome.

Use **Dashboard** for an overview and shortcuts. Dashboard cards can show startup or earlier results. For a fresh individual result, open **Checks**, expand the relevant group, select the named row, verify the details heading, and choose **Run just this**. The **Include** checkbox changes batch selection. Use **Run selected** only when the requested set matches the selected rows. Wait for a terminal status and verify a new completion time or run ID. Inspect details and report missing fields separately. See the [Hardware Inventory walkthrough](hardware-inventory.md) for freshness and recovery.

| Check | What to read |
| --- | --- |
| Hardware inventory | Computer model, CPU model, physical cores and logical threads, installed memory, and physical drives. |
| Temperatures & fans | Sensor and component labels, units, observed temperatures and fan speeds. Missing fan readings mean unavailable. |
| Device Manager & drivers | Device issues, affected devices, and driver details. |
| Drive health & free space | Per-drive status and warnings, with unknown or unsupported readings identified explicitly, plus each volume's free space; a nearly full volume is a warning on its drive. This differs from Disk speed test. For free space alone, use this check rather than the Large files & folders scan. |
| Resource hogs & uptime | CPU and memory pressure, uptime, and the processes shown as top consumers. |
| Battery & power plan | Health, charge, power source and plan where shown, one card per battery (`battery`, `battery-2`). The battery condition test adds fault rows (Windows battery status, critical state, impossible charge states, temperature, voltage, deep discharge, corrupt capacity: each fails the check), a Charging check row (on AC below a level a charge limit could hold it at, it watches up to 90 s; "Not charging" fails, "Holding at N% (a charge limit may be set)" does not), and a Calibration row (warning). The card's note holds the guided step (charge 60 min, let it cool, calibrate). A missing battery may be expected on a desktop. |
| Sleep, wake & standby drain | Sleep states (Modern Standby or S3), battery used per hour asleep over the last 7 days, recent wakes with their cause, failed resumes, wake-armed devices, wake timers and current sleep blockers. Wake timers and sleep blockers need administrator rights; report them as unread, not as problems. Stopping a device from waking the PC is an undoable fix that needs the technician's choice. |
| Network & Wi-Fi | Active adapters and connection details, signal when reported, and errors. This differs from Network stability test. |
| Services | Running services and automatic services that are stopped. Inspect before considering service actions. |
| Windows error log | Counts, time window, event source and affected application where shown. |
| Crashes & unexpected restarts | Preserve the time window for each count. Distinguish crashes, freezes, and unexpected restarts. Older blue-screen results may appear in History. |
| Programs & updates | Windows version, update information, and installed program details where relevant. |
| Security essentials | Report the individual findings and any unavailable checks. |
| Windows component store (DISM) | Report the scan finding and whether repairable corruption was detected. A scan result does not authorize a repair. |
| Protected system files (SFC) | Report verification findings. Keep verification and repair separate. |
| NPU (AI accelerator) test | Locate the check if the build and hardware expose it. Report detection and the test result separately. |

Some details pages have sortable tables, drawers, review marks, service actions, remediation, and diagnostic evidence tools. Open drawers to read the underlying findings. Treat marking reviewed, starting or stopping services, applying repairs, copying data for external review, and sending evidence to Copilot as separate user-directed actions.

## Other RPCD screens

| Screen | Workflow and evidence |
| --- | --- |
| Stress tests | Verify the intended CPU, memory, disk speed, GPU, or network stability test and selected scope. Run only the requested test or suite. Record measurements and units, each terminal outcome, and cancellation or skipped tests. Check the suite still has control after reconnecting. Use a designated test machine for release verification because stress tests can load the PC. |
| Interactive tests | Choose the individual test or verify the exact selection before starting. Coordinate with the person at the PC when physical input, a visual judgment, or audio is required. Capture the test's measured evidence separately from a person's pass or fail judgment. |
| Security audit (one of the checks) | Open it on the Checks page and read its findings, severity, and unavailable sections. Review the details of each requested check. Keep remediation separate from inspection. |
| Benchmark | Set the enabled tests, confirm that list, then run. Do not start a pass on whatever is already ticked. See [Performance benchmark](#performance-benchmark). |
| Service (the page at /workflow: check, fix, report) | Run the diagnostics phase, inspect the findings and proposed fixes, and verify exactly which actions are selected. The action that starts restart, benchmark, fixes, and reporting changes the PC. Review the scope with the user before starting. Follow progress through reconnects, and report completed, skipped, and failed actions separately. Let the user handle Windows credentials directly. |
| QA check (/certificates, not in the menu; the Service page makes the certificate) | Inspect the bench QA scope before running it. Keep QA results, branding changes, and certificate generation or sharing as separate tasks. Verify the branding preview before a requested save. Verify the finished certificate and requested output destination before export or sharing. |
| History | Identify the computer, check name, capture time, and status before reading an earlier run. Attribute every historical result to its timestamp. For a requested export, verify the scope and destination first. |
| About | Read the app version and any available build details. Use the running RPCD version to choose a tested guide. |

### Performance benchmark

`start_benchmark` measures the tests already enabled on that PC. The saved list is per PC and is often stale: Speedometer is on by default and DeveloperCSharp is off by default, so a pass can measure browsing speed and skip a requested C# build. A request for specific tests, or to run all benchmarks, is the yes to change that saved list. Set it and confirm it before starting.

1. `set_benchmark_tests` with `enabled` empty (`[]`). That turns every test off.
2. `set_benchmark_tests` again with `enabled` set to only the requested ids, for example `["DeveloperCSharp"]`. For a request to run all benchmarks, that list is every id in `report.available` (every test with a checkbox, `available: true`). The saved default is not "all".
3. Confirm the enabled list matches that set exactly, and nothing else. Read `report.enabled` from the `tests_set` result. The same fact is in `bench-report-data`: `settings.enabled`, and each `tests` row's `enabled` (`id`, `available`, `control` when the PC can run it). On the page, contract 3 marks it on `bench-enable-{Kind}` (`data-bench-test`, `data-enabled`).
4. Call `start_benchmark` only when that list is exactly the requested ids. When it is not, leave the pass unstarted.

Example, C# clean build only:

```
set_benchmark_tests enabled=[]
set_benchmark_tests enabled=["DeveloperCSharp"]
confirm report.enabled is ["DeveloperCSharp"]
start_benchmark
```

Example, every available test:

```
set_benchmark_tests enabled=[]
set_benchmark_tests enabled=[<every id in report.available>]
confirm report.enabled equals that available list
start_benchmark
```

If a named test is unavailable (no checkbox; the page's `reason`), `set_benchmark_tests` returns `invalid_argument` and changes nothing. Say why and leave the pass unstarted. An unavailable kind that is still saved as enabled has no checkbox to clear. When `settings.enabled` still contains it after the empty call, the list does not match, so leave the pass unstarted.

Then record the **before** baseline and use the matching **after** pass. Compare like-for-like metrics and units. Record whether each pass included a restart. Use a restart action only when explicitly requested, and verify the pending phase before resuming. **Start over** clears the comparison. The service workflow's before and after passes use this same saved list. When the person named which tests those passes should include, set and confirm the list before starting the workflow.

For **Keyboard**, compare layout candidates with the actual keyboard and have the person at the PC confirm the layout and press the keys. Browser-generated key presses are not physical keyboard evidence. For **Display**, have the person look at the panel and report defects. For **Webcam**, verify the selected device and ask the person to confirm the preview and outcome. For **Speaker to microphone** and **Microphone to speaker**, verify the direction and devices, coordinate playback or speech with the person, and record what was measured and what they confirmed. Treat reset, pass with note, failure, cancellation and unavailable hardware as distinct outcomes.

## Metadata and verification

See the [page-by-page browser contract plan](browser-contract.md) for existing selectors, proposed additions, and release test requirements.

Use the [inventory metadata proposal](hardware-inventory.md#proposed-browser-metadata) across diagnostics. Add stable IDs for the screen, check, action and result fields. For batch actions, expose the selected check IDs and the accepted run ID for each check. Expose exact timestamps, result source, explicit units, and separate missing values from zero. For interactive tests add a waiting-for-person state and the source of the recorded outcome. For restarts and workflows expose the pending phase and action scope. For remote sessions expose whether the viewer has control and whether the session is connected. Keep credentials and session tickets out of metadata.

Before release, check every navigation destination and exercise each read-only check where hardware permits. Use a test machine and a person at the PC to verify interactive tests, and a disposable setup for repairs, restarts and state changes. Include earlier results, failures, unavailable hardware, view-only mode, reconnects and two runs in the same minute. Record app version, workflow, starting state, observed transitions, final result and which steps needed a person.

### Live verification on BUDSLAPTOP

Hardware Inventory previously ran to completion in the remote browser. In the follow-up TestShop session, I verified page content for Checks, Service workflow, Stress tests, Interactive tests, Security audit, Performance benchmark, QA & branding, History, and About. The Dashboard link left the prior screen visible, so Dashboard navigation remains unverified.

The remote browser sometimes still showed the prior page immediately after navigation. Wait for the exact destination heading or a unique page marker before reading results or clicking actions. A completed link click alone does not establish that the destination is ready.

Dashboard baseline on build `1.2.0-ci.650.1+db0628f92a0f5cf792b32ea6b972c4300d71a7b5`: the Dashboard anchor had an empty `href` when inspected from both About and Checks. After clicking from each screen, the browser path and heading stayed on the starting page. No `dashboard-title` appeared within five seconds. Add a regression check that Dashboard navigates from both routes and renders its destination marker.

The follow-up verified navigation and visible controls. It did not verify fresh runs beyond the earlier Hardware Inventory test. Benchmark's no-restart option was visible, and the After pass was disabled without a baseline. Interactive batch start was disabled in the observed state; the reason was not verified. History grouped earlier results by day and displayed outcome counts. About showed version 1.2.0 and a separate build version field.
