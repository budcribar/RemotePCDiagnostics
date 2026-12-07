# Typed app messages (checks.*)

Admin and its MCP tools can run and read checks without driving the Checks page. They send typed **app messages** through the relay, using RemoteBlazorWebView 11.0.0.4+ (`AppMessageIPC.Send`). The app answers with the same services the page uses. So a run started by a message shows on the Checks page exactly as if the person had pressed the button, and a run the person started shows in `checks.status`.

The page and its browser contract stay in place for UI testing (Playwright) and for browser agents.

## The contract

[`ChecksCommandsContract.cs`](../../src/RemotePCDiagnostics.Composition/Commands/ChecksCommandsContract.cs) is the whole contract: the interface `IChecksCommands`, its requests and replies, and the JSON context. Admin keeps an exact copy of the file. On both sides, the `PeakSWC.RemoteWebView.AppMessages` generator turns it into:
- `ChecksCommandsClient`, the caller's side;
- `ChecksCommandsMessages.MapChecksCommands`, the app's side.

| Message | What it does | Outcomes |
|---|---|---|
| `checks.list@1` | Every Run all check (available, enabled, reason, quick), the profiles, and `rows`: the Checks page list as `checks-list-data` gives it | |
| `checks.run@1` | Run all with no ids. With ids, ticks exactly those and runs them. With a profile, runs that profile's available checks. With `quick: true`, runs the Quick checks set (catalog `Quick`: checks that usually finish within about 15 s). Returns once the run has started | `checks_started`, `running`, `unknown_check`, `unknown_profile`, `invalid_argument`, `nothing_to_run` |
| `checks.run_one@1` | Starts one check as its "Run just this" button does (the ticks stay as they are). Returns its run id | `check_started`, `running`, `busy` (`blockedBy` names the other integrity scan), `unknown_check`, `unavailable` |
| `checks.activity@1` | What runs now, wherever it was started: the page's `activity-data` JSON | |
| `checks.status@1` | The group run in progress or the last one: each step's state, the steps still to come, whether a stress test runs | |
| `checks.stop@1` | Stops the group run | `stopping`, `not_running` |
| `checks.result@1` | A check's latest result. `report` is the page's `area-report-data` JSON (the hardware inventory's too). `fields` holds the page's `data-field` figures for DriveHealth, Sensors, Crashes and Osquery. `build` is the app's version | `ok`, `running` (state `waiting` while queued), `not_run`, `unknown_check` |
| `checks.set_enabled@1` | Exactly one of enable, disable, only, all, profiles, as the page's switches do (session-only in a remote session, like the page) | `checks_set`, `profiles_set`, `busy`, `unknown_profile`, `invalid_argument` |

## Rules

- Never change a message's request or reply in a way that an older copy of the contract can't read. Add optional fields, or add the message again under a new version (`checks.run@2`) and keep `@1` answering.
- Long work starts and returns at once, and the caller follows it with `checks.status` and `checks.result`. A message may take at most the relay's timeout (default 30 s, up to 5 min).
- Both hosts map the messages before the session starts (`RpcdAppMessages.MapRpcdCommands`): the WPF `MainWindow` and the Linux/macOS `Host.Unix`.

## Fixes (fixes.*)

[`FixCommandsContract.cs`](../../src/RemotePCDiagnostics.Composition/Commands/FixCommandsContract.cs) is the second contract (`IFixCommands`); Admin keeps an exact copy of it too.

| Message | What it does | Outcomes |
|---|---|---|
| `fixes.apply@1` | Starts a fix the check's latest report offers (kind and target as its actions list them), checked as the confirmation dialog checks it: a choice, the option box, consent. After a fix that changed something succeeds, the check runs again quietly, as on the page | `fix_started`, `fix_running`, `unknown_check`, `run_check_first`, `fix_not_offered`, `choice_required`, `choice_not_offered`, `choice_unavailable`, `consent_required`, `not_allowed`, `fix_failed` |
| `fixes.state@1` | The fix running now and the last one that ended: the page's `fix-data` JSON | |
| `fixes.suggestions@1` | The suggestion panel of ResourceHogs (memory) or DriveHealth (caches and leftovers): the page's `mem-suggest-data` / `storage-cleanup-data` JSON. Starts the memory scan when none ran, as opening the page does | `ok`, `unknown_check` |
| `fixes.suggestion@1` | Runs one panel button (a suggestion action type, CleanStorage, ForceCloseApp, UndoSuggestion, MeasureStorageCleanup), as the page does once confirmed | `started`, `busy`, `unknown_check`, `not_offered` |
| `fixes.service@1` | Starts, stops or restarts a service from the Services check's latest result, as the row's button does once confirmed (same protection rules), and answers when Windows has done it: `status` is the new state | `ok`, `fix_failed`, `not_allowed`, `run_check_first`, `unknown_service`, `busy`, `invalid_argument` |

## Stress tests (stress.*)

Contract: `src/RemotePCDiagnostics.Composition/Commands/StressCommandsContract.cs` (Admin keeps a copy), handled by `StressCommands`.

| Message | What it does | Outcomes |
|---|---|---|
| `stress.state@1` | The Stress tests page's `stress-data` JSON (mode, running, progress, lastSuite, tests) | |
| `stress.run@1` | Ticks exactly the named tests, sets the length (`extended`), and presses Run selected; answers once the suite has started | `stress_started`, `running`, `unknown_test`, `nothing_to_run` |
| `stress.stop@1` | Stops the run, as the banner's Cancel does | `stopping`, `not_running` |

## Service workflow and QA run (workflow.*, qa.*)

Contract: `src/RemotePCDiagnostics.Composition/Commands/WorkflowCommandsContract.cs` (Admin keeps a copy), handled by `WorkflowCommands`.

| Message | What it does | Outcomes |
|---|---|---|
| `workflow.state@1` | The Workflow page's `workflow-data` JSON | |
| `workflow.act@1` | One Workflow page button: `start_checks` (`startOver`), `set_fixes` (`fixIds`), `recommended`, `start`, `cancel`, `publish`, `undo` / `redo` (`fixId`) | see the contract |
| `qa.state@1` | The QA certificate run: running, status, items, skipped, waitingFor, and the certificate snapshot once it isn't running | |
| `qa.run@1` | Starts the QA run with `items` (default: the page's default items that need no one at the PC); guided items are refused remotely | `qa_started`, `running`, `busy`, `needs_person`, `unknown_item`, `unavailable` |
| `qa.stop@1` | Stops the QA run | `stopping`, `not_running` |

## Benchmark (benchmark.*)

Contract: `src/RemotePCDiagnostics.Composition/Commands/BenchmarkCommandsContract.cs` (Admin keeps a copy), handled by `BenchmarkCommands`.

| Message | What it does | Outcomes |
|---|---|---|
| `benchmark.state@1` | The Benchmark page's `benchmark-data` JSON, plus the upload state (uploading, failed, message, compare link, seq) | |
| `benchmark.act@1` | One Benchmark page action: `run` (`pass`, `restart`), `stop`, `clear`, `set_tests` (`enabled`: test names; kinds this PC can't run keep their saved choice), `set_runs` (`runs`: 1, 3 or 5), `upload` (answers once the upload finished) | `started`, `restart_requested`, `blocked`, `restart_refused`, `stopping`, `not_running`, `cleared`, `nothing_to_clear`, `busy`, `tests_set`, `runs_set`, `invalid_argument`, `uploaded`, `upload_failed`, `upload_not_set_up`, `no_results` |

## Security audit and undo changes (audit.*, changes.*)

Contract: `src/RemotePCDiagnostics.Composition/Commands/AuditCommandsContract.cs` (Admin keeps a copy), handled by `AuditCommands`.

| Message | What it does | Outcomes |
|---|---|---|
| `audit.state@1` | Running, status, message, run id, and once finished the page's `audit-report-data` JSON | |
| `audit.run@1` | Starts the audit (Start audit / Run again); `recheckFailed` re-checks only the settings that need attention | `audit_started`, `running`, `busy`, `nothing_to_recheck`, `unavailable` |
| `audit.stop@1` | Cancels the running audit | `stopping`, `not_running`, `unavailable` |
| `changes.state@1` | The Undo changes panel's `undo-data` JSON (pending, permanent, busy, resultSeq, lastResult) | |
| `changes.undo@1` | Undoes one change (`id`) or every pending change (`all`) in the background; `resultSeq` goes up when it finishes | `undo_started`, `busy`, `not_found`, `nothing_to_undo`, `invalid_argument` |

## History, boot memory test, video playback choices, About (history.*, memory.*, video.*, about.*)

Contract: `src/RemotePCDiagnostics.Composition/Commands/PcInfoCommandsContract.cs` (Admin keeps a copy), handled by `PcInfoCommands`.

| Message | What it does | Outcomes |
|---|---|---|
| `history.read@1` | The History page's `history-data` copy for `range` (Last24Hours, Last7Days, Last30Days, All), `checkId` and `outcome` | `ok`, `invalid_argument` |
| `memory.state@1` | The boot memory test's `memdiag-data` copy (`refresh` reads Windows again first) | `ok`, `unavailable` |
| `memory.schedule@1` | Schedules it: `mode` standard or extended, `when` now (restart in 60 s) or next | `scheduled`, `restart_requested`, `busy`, `needs_agent`, `schedule_refused`, `loading`, `invalid_argument`, `unavailable` |
| `memory.cancel@1` | Takes it off again | `cancelled`, `not_scheduled`, `cancel_failed`, `loading`, `unavailable` |
| `video.state@1` | The video playback test's `videoplayback-data` copy | `ok`, `unavailable` |
| `video.set@1` | Sets `mode` (stress, media_apps), `streams` (1 to 16, also while it runs) and `minutes` (1, 2, 5, 10) | `set`, `busy`, `invalid_argument`, `unavailable` |
| `about.info@1` | The About page's `about-report-data` copy | |
