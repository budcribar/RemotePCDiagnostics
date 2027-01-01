# Architecture cleanup plan

Remaining work from the architecture review of `budcribar/RemotePCDiagnostics`. This is a checklist of duplication, inconsistency, code smells, and layering issues that are still present. Visual restyling is out of scope. Compatibility and migration are out of scope.

- **Date:** January 1, 2027
- **Checked against:** `main` at `81a6575f2d1d54b7c2f62a8ac2beb7c8349fb843` (includes merged PR [#739](https://github.com/budcribar/RemotePCDiagnostics/pull/739) and PR [#740](https://github.com/budcribar/RemotePCDiagnostics/pull/740))
- **Original review base:** `61cc3240`

Counts from `rg` over `src/` unless noted: 900 `.cs`, 141 `.razor`, 35 source files over 1,000 lines.

## Constraints

- RPCD has no customers, so no backward-compatibility or migration work is needed.
- Do not restyle the UI (colors, fonts, sidebar).

## Already addressed

- **D1** (Interactive tests page copies lookup, cancel, and result plumbing) — fixed by merged PR [#739](https://github.com/budcribar/RemotePCDiagnostics/pull/739). `InteractiveTestsPage.razor` is 419 lines (the list, Run selected, the banner, and who has control). Each of the 16 tests is a class plus a pane under `src/RemotePCDiagnostics.UI/InteractiveTests/`. `InteractiveTest` owns start/cancel/result; `InteractiveTestSet` is the one list of tests, including link lookup by id or module slug (`InteractiveTestSet.cs` lines 41–45). `InteractiveTest.Name` uses `TestNames.ForModule` (`InteractiveTest.cs` line 36). The page injects `AppServices`, not `IServiceProvider` (`InteractiveTestsPage.razor` lines 11–14).
- **S1, interactive page only** — the 3,090-line `InteractiveTestsPage.razor` god class is gone. Other god classes in S1 remain.
- **I3, interactive page only** — `InteractiveTestsPage.razor` no longer injects `IServiceProvider`. Dashboard, Checks, and Settings still do.
- **S3, evidence moved** — the empty `catch (Exception)` around the AudioDevices re-run is now `AudioDevicesInteractiveTest.cs` line 67 (`OpenedAsync`), not `InteractiveTestsPage.razor` line 2739. The swallow itself is still open under S3.

PR #740 (`CopilotHandoff.DetectAvailable` UI stall and a smoke-theme timeout) did not close any review finding.

## Remaining issues

### Duplication

#### D2. Report localization by English source text

- [ ] **D2** — High

**Evidence:** `AreaDisplayText.cs` (385 lines) maps English to keys: `["Windows version"] = "AreaCard.WindowsVersion"` (lines 10–12), `["Result"] = "AreaCol.Result"` (line 199). Lookup is exact English (`CardTitleKeys.TryGetValue`, lines 372–384). `AreaModuleBase.Plural` (`AreaModuleBase.cs` line 39) builds English plurals (`one + "s"`). Linux cards with different English still miss the dictionary (`LinuxDiskSurfaceScanCheck.cs` line 29, `"No disks found"`).

**Why it matters:** A wording change silently drops translation.

**Suggested refactor:** Stable ids on `AreaCard` / columns / actions (`TitleKey`, `ColumnKeys`); resolve with `CoreText.L` / `UiText.L`. English stays in resx only.

**Effort:** L **Risk:** Medium (snapshots currently key on English report text). With no customers, snapshot keys can change in the same commit.

#### D3. Two nearly identical string helpers

- [ ] **D3** — Medium

**Evidence:** `CoreText.L` (`CoreText.cs` lines 13–21) and `UiText.L` (`UiText.cs` lines 16–25) share ResourceManager + `ActiveCulture` + `OsTerminology.Adapt`. `CoreText.L(` appears 3,448 times in `src/`; Razor `L("` 2,190 times. `WorkflowCommands.cs` line 10 uses `UiText`; Core workflow uses `CoreText`.

**Why it matters:** Culture and missing-key fixes must be made twice.

**Suggested refactor:** One `LocalizedText` helper parameterized by `ResourceManager`.

**Effort:** S **Risk:** Low.

#### D4. Test launcher fakes recopied

- [ ] **D4** — Low

**Evidence:** Shared `ScriptedLauncher` is in `AreaTestSupport.cs` lines 12–43. Private copies remain in `VendorDriverVerificationTests.cs` line 96, `VendorDriverReinstallTests.cs` line 27, `DiagnosticsQueryCommandsTests.cs` line 17; `StubLauncher` in `BenchmarkAndSecurityAuditPageTests.cs` line 62, `BadHardwareErrorPropagationTests.cs` line 320, `CountdownTests.cs` line 27. Eight test files declare one of those types (including the shared helper and `BundledOutOfProcessTests.cs` line 166, a different `IModuleHostLauncher` fake).

**Why it matters:** Native-ops recording exists only on the shared fake.

**Suggested refactor:** Use `AreaTestSupport.ScriptedLauncher` everywhere it implements `IProcessLauncher`.

**Effort:** S **Risk:** Low.

#### D5. Linux checks restate identity and English failure text

- [ ] **D5** — Medium

**Evidence:** Windows `EventLogModule.cs` lines 16–17 use `CoreText.ModuleName` and `Failure.EventLog`. Linux `LinuxEventLogCheck.cs` lines 16–20 use fallback `"System error log"` and English `NoJournal` / `NoLogMessage`. Hardcoded `DisplayName`: `LinuxDiskSurfaceScanCheck.cs` line 17, `LinuxDriveSelfTestCheck.cs` line 17, `LinuxGpuChecks.cs` lines 65 and 137, `LinuxVideoPlaybackCheck.cs` line 17. Raw English `FailedMessage`: `LinuxDisplaysCheck.cs` line 19, `LinuxGpuChecks.cs` line 66, `LinuxDriversCheck.cs` line 16, `LinuxDiskSurfaceScanCheck.cs` line 18, `LinuxSoundCheck.cs` line 18. `LinuxChecks.For` logs every own-version check as `LinuxCheck` (`LinuxChecks.cs` line 72). File is `src/RemotePCDiagnostics.Composition/Linux/Checks/LinuxChecks.cs`.

**Why it matters:** Same id, different name and failure text by OS; logs cannot tell which Linux check failed.

**Suggested refactor:** Shared `ModuleIdentity` (slug, id, name key, failure key). `For<T>` per check class.

**Effort:** M **Risk:** Low.

### Inconsistency

#### I1. Display names resolved four ways

- [ ] **I1** — High

**Evidence:** `TestNames.cs` lines 5–18 say a test’s name comes from the module’s declared `DisplayName`, translated through `CoreText.ModuleName`. `ChecksPage.razor` uses `CoreText.ModuleName` for row titles (lines 71, 715–720, 816) but `m.DisplayName` for the banner (line 24), agent export (line 574), and progress aria-label (line 868). `AreaPage.razor` line 54 uses `m.DisplayName`. `WorkflowService.cs` lines 250–251, `WorkflowService.Service.cs` line 149, and `BenchQaRunner.cs` lines 551–668 use `Catalog.DisplayName`. `ModuleCatalog.Add` copies `m.DisplayName` at registration (`ModuleCatalog.cs` lines 197–200; `DiagnosticsService.cs` line 355). Language changes live (`SettingsPage.razor` lines 469–473); Agent RPCs can set `RequestCulture` (`SupportedLanguages.cs` lines 76–89). Catalog copies do not re-read culture. Linux `LinuxCrashesCheck` fallback is `"Crashes"` (line 18) vs Windows `"Crashes & unexpected restarts"` (`CrashesModule.cs` line 23). `LinuxSoundCheck` fallback is `"Sound check"` (line 17) vs catalog `"Sound"`. Interactive tests now call `TestNames.ForModule` (`InteractiveTest.cs` line 36); Checks, Area, workflow, QA, and the catalog still do not share that path.

**Why it matters:** After a language change or a non-English Agent request, some surfaces keep the old or English name.

**Suggested refactor:** Catalog stores keys. UI, workflow, QA, and exports call `TestNames.ForModule`.

**Effort:** M **Risk:** Low.

#### I2. Three module result shapes

- [ ] **I2** — High

**Evidence:** `AreaModuleBase.RefreshAsync` (`AreaModuleBase.cs` lines 16–27) returns `AreaReport.Failed(FailedMessage)`. `OnDemandModuleBase` maps cancel (`OnDemandModuleBase.cs` lines 33–43). `OsqueryModule.RefreshAsync` (`OsqueryModule.cs` lines 20–25) and `LibreHardwareMonitorModule.RefreshAsync` (`LibreHardwareMonitorModule.cs` lines 18–28) have no guard. `DiagnosticsService` then stores `ex.Message` (`DiagnosticsService.cs` lines 861–863) and hardcodes `"Cancelled"` (859), `"Couldn't run"` (843), `"Not run"` (969). Same literals: `DiagnosticStatus.cs` line 33, `ModuleInstances.cs` line 65. History still maps older `"Unavailable"` (`History.cs` line 266). Cards use a second enum, `AreaLevel` (`AreaReport.cs` line 4), mapped near lines 300–303.

**Why it matters:** Inventory/sensors can show raw exception text. History already uses cancel/couldn’t-run flags, but messages stay English.

**Suggested refactor:** `ModuleRun` helper for every `IDiagnosticModule`: cancel → `Cancelled` + localized message; failure → `FailedMessage` or `CouldNotRun`; never `ex.Message` in `DiagnosticResult.Message`.

**Effort:** M **Risk:** Medium (result snapshots). With no customers, snapshot text can change in the same commit.

#### I3. Pages mix `AppServices` with service location

- [ ] **I3** — Medium

**Evidence:** `AppServices.cs` lines 13–16: pages inject this instead of `IServiceProvider`. `Workflow` and `Benchmarks` are already fields (lines 23, 44). `Dashboard.razor` injects `IServiceProvider` (line 16) and resolves those services (lines 40, 45, 551, 556). Same inject: `ChecksPage.razor` line 19, `SettingsPage.razor` line 4. `InteractiveTestsPage.razor` no longer injects `IServiceProvider` (PR #739). `FingerprintPane.razor` line 3 now injects it for `ChecksScreenState`. `Services.GetService` / `GetService` appears on 22 UI files. `MainLayout.razor` uses `App.Benchmarks` / `App.Workflow` (lines 470, 485).

**Why it matters:** A host can fill `AppServices` and still miss a page that hits the container.

**Suggested refactor:** Pages use `App.Workflow` and `App.Benchmarks` only. Put remaining optional services (`ChecksScreenState`, history, journal) on `AppServices` where pages still resolve them from the container.

**Effort:** S **Risk:** Low.

#### I4. Fix planning keys off English button text

- [ ] **I4** — Medium

**Evidence:** `RemediationService.PlanCore` uses `action.ButtonText.StartsWith("Install ")` and `"Update "` (`RemediationService.cs` lines 226–231). `FixAccess.cs` line 117 uses `EmptyText?.StartsWith("Install the Agent"…)`.

**Why it matters:** Labels are localized (`AreaDisplayText.ActionLabel`). Prefix checks fail once a module emits a key or translated label.

**Suggested refactor:** `AreaAction.Intent` (Install / Update / Reinstall).

**Effort:** S **Risk:** Low.

#### I5. Platform branching lives in Core

- [ ] **I5** — High

**Evidence:** `docs/architecture.md` lines 45–46: Core knows nothing of Windows APIs. `RemotePCDiagnostics.Core.csproj` lines 16–19 reference LibreHardwareMonitorLib, System.Management, ServiceController. `WindowsRawInputMonitor.cs` (1,055 lines) and `WlanApi.cs` are in Core. `RemediationService.RunActionAsync` branches `IsWindows()` vs `powerprofilesctl` (lines 832–844). Core: 181 `OperatingSystem.IsWindows()` hits in 76 files; 40 `IsLinux()` hits in 12 files. Linux OS checks correctly live in Composition; many Windows readers do not.

**Why it matters:** Linux and simulation still compile Windows interop; new checks copy `IsWindows` instead of an interface.

**Suggested refactor:** Move Win32/WMI/raw-input types to Host or `Core.Windows`. Core keeps `IPhysicalInputMonitor`, `IWifiRadioSource`, etc. Fixes go through `IRemediationBackend`.

**Effort:** L **Risk:** Medium.

#### I6. Docs describe a previous tree

- [ ] **I6** — Low

**Evidence:** `docs/architecture.md` lists several projects as `net10.0` (lines 14–17); they are `net11.0`. It says the Agent “is not built” (line 107); `AgentHubSession.cs` is 2,227 lines and Host uses `GrpcBridgeFactory` (`HostServices.cs` line 34). It still routes privileged work over `AdminPipeProtocol` (lines 48, 65); that file now defines `IElevatedCommandBridge` over gRPC (lines 18–22). `docs/module-plugins.md` line 87 says `CompiledIn` is empty; it lists seven ids (`BuiltInModulesPlugin.cs` lines 24–26). `docs/agent-grpc-server-design.md` lines 22–26 still list a finished cutover.

**Why it matters:** Architecture work starts from the wrong map.

**Suggested refactor:** Update those three docs to match `main`.

**Effort:** S **Risk:** Low.

### Code smells

#### S1. God classes

- [ ] **S1** — High

**Evidence:** `RemediationService.cs` 3,347 lines: `Plan` (209) chains four planners; `ExecuteAsync` (697); `RunActionAsync` switch (820); constructor takes 24 optional dependencies (128–152). Also `HardwareQaCertificate.cs` 1,821, `AgentHubSession.cs` 2,227, `WorkflowService.cs` 1,368 (13 constructor deps, lines 19–23), `FrameworkBiosUpdateProvider.cs` 2,402, `BenchQaRunner.cs` 1,091, `Dashboard.razor` 1,144. `InteractiveTestsPage.razor` is 419 lines after PR #739 and is no longer in this list.

**Why it matters:** Fixes, workflow, QA, and Agent session changes collide in the same files.

**Suggested refactor:** `IFixHandler` per `RemediationKind` family. Split `WorkflowService` into check / review / apply / resume. Split Agent hub by command family.

**Effort:** L **Risk:** Medium.

#### S2. BIOS providers reimplement catalog parsing

- [ ] **S2** — Medium

**Evidence:** Shared `BiosProviderCommon.TryNormalizeSha256` (`BiosProviderCommon.cs` line 678). Dell wraps it as `TryExtractValidSha256` (`DellBiosUpdateProvider.cs` lines 1091–1093); HP wraps it as `TryExtractValidSha256` (`HpBiosUpdateProvider.cs` line 672). Acer, Asus, MSI, Framework, and Surface each parse vendor JSON/XML for sha256 (`AcerBiosUpdateProvider.cs` line 350, `AsusBiosUpdateProvider.cs` line 331, `MsiBiosUpdateProvider.cs` line 503, `FrameworkBiosUpdateProvider.cs` lines 866, 1214). Eight provider classes; Framework 2,402, Surface 1,517, Lenovo 1,412, Dell 1,117, MSI 1,026.

**Why it matters:** Hash, allow-list, and ranking bugs get fixed for one vendor and missed for another.

**Suggested refactor:** `BiosCatalogClient` + `BiosCandidate`; vendors supply URL, parse, and installer command. Share download, hash, and rank first.

**Effort:** L **Risk:** Medium.

#### S3. Swallowed exceptions

- [ ] **S3** — Medium

**Evidence:** 519 `catch { }` in 182 files under `src/`. Many guard event invoke (`DiagnosticsService.cs` lines 168, 206, 832, 868). Stronger: `AudioDevicesInteractiveTest.cs` line 67 `catch (Exception) { }` around the AudioDevices re-run (`OpenedAsync`); `InteractiveTestsPage.razor` lines 224–230 swallow JS init; `AgentHubSession.cs` line 764; `DiagnosticsService.cs` line 283 swallows detection `after`; line 1017 swallows `m.Stop()`. `BuiltInModulesPlugin.MissingModuleDlls` ignores manifest read errors (`BuiltInModulesPlugin.cs` line 34).

**Why it matters:** Interactive audio can fail with no log; package check can call a DLL missing when it is unreadable.

**Suggested refactor:** Log at Warn; keep empty catch only for `ObjectDisposedException` on cancel.

**Effort:** S **Risk:** Low.

#### S4. Sync-over-async on hardware and Linux readers

- [ ] **S4** — Medium

**Evidence:** 51 `GetAwaiter().GetResult()` calls in 32 files. Examples: `WindowsDiskBlockDevice.cs` lines 207–210, `LhmSensorProvider.cs` line 63, `LinuxHwmonSensorProvider.cs` line 56, `LinuxVideoPlaybackSource.cs` (9), `LinuxWifiConnector.cs` (4), `MediaCaptureWebcamIo.cs` lines 32 and 54, `MachineTweaks.cs` line 507 (`src/RemotePCDiagnostics.Core/Session/MachineTweaks.cs`).

**Why it matters:** Check threads block on Agent/WMI/sysfs.

**Suggested refactor:** Async `ReadAsync` on sensor, disk, webcam, and tweak APIs.

**Effort:** M **Risk:** Medium.

#### S5. Static culture and ad-hoc HTTP clients

- [ ] **S5** — Medium

**Evidence:** `SupportedLanguages.ActiveCulture` is process-wide plus `AsyncLocal` (`SupportedLanguages.cs` lines 66–76). `CoreText` / `UiText` are static. Core constructs `HttpClient` in `BiosProviderHttp.cs` lines 183 and 1299, `SpeedometerBenchmark.cs` lines 134, 402, 471, `VendorDriverInstaller.cs` line 36. Tests already force Windows wording (`BunitTestSetup.cs` lines 18–19).

**Why it matters:** Culture is hard to isolate; ad-hoc clients skip a shared handler policy.

**Suggested refactor:** Inject `ITextLocalizer` and `HttpClient`. Wrap the statics first.

**Effort:** M **Risk:** Low for HTTP; Medium for localizer.

#### S6. Cancel message lowercases the display name

- [ ] **S6** — Low

**Evidence:** `OnDemandModuleBase.cs` line 33: `$"The {DisplayName.ToLowerInvariant()} was cancelled."`

**Why it matters:** Breaks German nouns and ignores resx.

**Suggested refactor:** `CoreText.L("Status.CancelledNamed", DisplayName)`.

**Effort:** S **Risk:** Low.

### Structure / layering

#### L1. Built-in modules live in three places

- [ ] **L1** — Medium

**Evidence:** `src/Modules` has 51 plugin projects. Core still owns DISM/SFC (`DismScanHealthModule.cs`, `SfcVerifyOnlyModule.cs`), sensors (`LibreHardwareMonitorModule.cs`), crashes (`CrashesModule.cs`), disk surface scan (`DiskSurfaceScanModule.cs`), cooling (`CoolingTestModule.cs`), GPU memory (`GpuMemoryModule.cs`), and audio/webcam analysis. `CompiledIn` keeps keyboard, display, pointer, benchmark, Windows integrity, memory scan, storage scan (`BuiltInModulesPlugin.cs` lines 24–26; file lives in Composition). `BuiltInModules.Descriptors` is a 58-entry English table (`ModuleCatalog.cs` lines 8–73). Linux replaces some modules in `LinuxChecks.OwnVersions` (`LinuxChecks.cs` lines 45–59). PR #739 added a UI pane per interactive test; a new hands-on test still needs a descriptor, a module, a Linux stand-in when the OS differs, an `InteractiveTest` plus pane, and localization maps.

**Why it matters:** A new check needs a descriptor, a plugin or Core type, an optional Linux stand-in, a UI pane, and localization maps.

**Suggested refactor:** Manifests as the source of descriptor fields. Keep CompiledIn only for modules that cannot ship as DLLs.

**Effort:** L **Risk:** Medium.

#### L2. Abstractions types sit in Core namespaces

- [ ] **L2** — Low

**Evidence:** `AreaModuleBase` is in Abstractions but namespace `RemotePCDiagnostics.Core.Areas` (line 1). Abstractions `RootNamespace` is `RemotePCDiagnostics.Core` (csproj line 10). Modules already reference Core.

**Why it matters:** The project boundary is easy to violate.

**Suggested refactor:** Document Abstractions as the contract assembly, or rename namespaces only with the identity/result cleanup.

**Effort:** M **Risk:** Medium.

#### L3. Query-command stacks are parallel

- [ ] **L3** — Low

**Evidence:** Windows query commands span four files (3,167 lines); Linux two files (1,641 lines). Shared helpers already exist (`DiagnosticQuerySupport.MaskUserPaths`, `CapText`). Linux still reshapes journal/crash/program rows beside the Windows path. macOS has `MacOsDiagnosticsQueryCommands.cs` (91 lines).

**Why it matters:** Admin answers for crashes or programs can diverge in fields and caps.

**Suggested refactor:** Shared row DTOs and paging; OS classes only collect.

**Effort:** M **Risk:** Low.

#### L4. `RemediationKind` is a closed contract enum

- [ ] **L4** — Medium

**Evidence:** `AreaReport.cs` lines 7–80+ list dozens of kinds (69 values), including DISM/SFC, audio endpoints, and later Linux firmware. `RunActionAsync` switches on that enum (line 820).

**Why it matters:** Every new fix edits Abstractions, the 3,347-line service, undo rules, and localization.

**Suggested refactor:** Dispatch through `IFixHandler` so Linux and Windows handlers register separately.

**Effort:** M **Risk:** Low.

## Suggested sequencing

1. Docs + name lookup (I6, I1, D3). Route labels through `TestNames`; stop freezing `DisplayName` on the catalog.
2. Module run contract (I2, S6). Then inventory and sensors can join the helper.
3. `AppServices` only (I3) and fix intents (I4). Interactive tests already use `AppServices`.
4. Fix handlers (S1, L4). Linux handlers register beside Windows. The interactive page split (D1) is done.
5. Report keys instead of English maps (D2), after shared identity helpers (D5).
6. Move Windows types out of Core (I5), then BIOS pipeline (S2) and query DTOs (L3).
7. Async hardware reads (S4) with I5, because those interfaces will change anyway.

## Quick wins

- [ ] Point Dashboard at `App.Workflow` / `App.Benchmarks`; drop unused `IServiceProvider` injects on Dashboard, Checks, and Settings where `AppServices` already has the service.
- [ ] Replace Linux hardcoded `DisplayName` / `FailedMessage` with existing `Module.*` and `Linux.*.Failed` keys.
- [ ] Use `RpcdComposition.For<T>` per Linux check instead of `For<LinuxCheck>`.
- [ ] Localize runner `"Cancelled"`, `"Couldn't run"`, `"Not run"`, and `OnDemandModuleBase.CancelledMessage`.
- [ ] Log swallowed exceptions on `AudioDevicesInteractiveTest.OpenedAsync` and `AgentHubSession`.
- [ ] Delete private `ScriptedLauncher` / `StubLauncher` copies that implement `IProcessLauncher`.
- [ ] Stop matching `ButtonText.StartsWith("Install ")`.
- [ ] Refresh `docs/architecture.md`, `docs/module-plugins.md` (`CompiledIn`), and the gRPC cutover checklist.
- [ ] Give `AreaModuleBase.Plural` a culture-aware rule.
- [ ] Have `AreaPage` and the Checks banner/export use `TestNames.ForModule`.
