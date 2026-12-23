# RPCD agent as a gRPC server

## Purpose

This document records the selected direction for the elevated RPCD Agent: expose a local gRPC service over a local OS-secured IPC transport (Windows named pipe; Unix domain socket on Linux) and have the desktop Host call it. It inventories the current Admin Pipe operations to guide a protocol migration. It is a design proposal; it does not change the agent or its wire protocols.

## Current architecture

RPCD has two separate agent communication paths today:

1. **Host to elevated Agent on the same PC:** the user-mode Host sends privileged work to the Agent through the ACL-secured Windows Admin Named Pipe (`AdminPipeProtocol`) — or, on Linux, the Unix domain socket `/run/remotepcdiagnostics/agent.sock` (mode `0666`) with `SO_PEERCRED` caller verification (see [linux.md](linux.md#the-agent-on-a-linux-pc)). This covers WMI, sensors, DISM/SFC, system repairs and settings, protected state, the change journal, and BIOS work. The Host is intentionally not elevated.
2. **Agent to relay:** the Agent is already a gRPC **client**. It makes an outbound TLS connection to `AgentHub.Connect`, a long-lived bidirectional stream described in [`src/RemotePCDiagnostics.Agent/Protos/agent.proto`](../src/RemotePCDiagnostics.Agent/Protos/agent.proto). It sends hello/heartbeat/progress/outbox messages and receives relay commands.

The selected design replaces the custom JSON request protocol on path 1 with a **local gRPC service hosted by the Agent and transported over a named pipe (Windows) or Unix domain socket (Linux)**. It does not add a TCP listener. Keep the existing outbound AgentHub connection for relay communication: NATs and endpoint firewalls commonly allow outbound HTTPS but block inbound connections, and the relay already brokers remote commands.

Note that [`RemotePCDiagnostics.Agent.csproj`](../src/RemotePCDiagnostics.Agent/RemotePCDiagnostics.Agent.csproj) already targets `net11.0` and includes `<FrameworkReference Include="Microsoft.AspNetCore.App" />` (currently referencing `Grpc.Net.Client` only). Adding `Grpc.AspNetCore.Server` will not introduce a new shared-framework dependency, though `PublishReadyToRun` size and startup time should still be checked.

## Proposed shape

The elevated Agent hosts a local `AgentControl` gRPC service. The Host is its client. The named pipe (or Linux Unix domain socket) remains the local transport and OS access-control boundary; gRPC replaces the current length-prefixed JSON framing and hand-written operation dispatch. The remote `AgentHub` protocol remains separate and unchanged.

```text
Remote admin site
       | existing TLS gRPC session (outbound)
       v
Relay <---- AgentHub.Connect ---- Elevated Agent
                                     ^
                       local gRPC    | (named pipe / Unix socket)
                                     v
                              User-mode Host
```

The local service should expose typed operations, not a generic command/shell endpoint. Long-running work should return a request ID and publish typed progress. The Host should persist or display results through its existing diagnostics/result services; the Agent remains responsible for privileged OS access and should not become a second UI or result database.

## Example local gRPC definition

This is an illustrative starting point, not a complete contract. The inventory below should drive the final methods and message types. A full draft covering all 35 current Admin Pipe operations is saved at [`docs/proposals/agent_control.proto`](proposals/agent_control.proto). Keep request/response fields explicit and additive; reserve removed field numbers and names. Keep this local schema separate from `agent.proto`, which is shared with the relay/admin service.

```proto
syntax = "proto3";

package rpcd.agent.v1;
option csharp_namespace = "RemotePCDiagnostics.Agent.Grpc.V1";

import "google/protobuf/empty.proto";
import "google/protobuf/timestamp.proto";

service AgentControl {
  rpc GetStatus(google.protobuf.Empty) returns (AgentStatus);
  rpc ReadHardwareSnapshot(HardwareSnapshotRequest) returns (HardwareSnapshot);
  rpc RunSystemFileCheck(SystemFileCheckRequest) returns (stream OperationUpdate);
  rpc ApplySettings(SettingsRequest) returns (stream OperationUpdate);
  rpc ReadProtectedState(ProtectedStateRequest) returns (ProtectedStateResponse);
  rpc WriteProtectedState(WriteProtectedStateRequest) returns (OperationResult);
  rpc ReadChangeJournal(ChangeJournalRequest) returns (ChangeJournalResponse);
  rpc UndoChanges(UndoChangesRequest) returns (stream OperationUpdate);
  rpc CancelOperation(CancelOperationRequest) returns (google.protobuf.Empty);
}

message AgentStatus {
  string version = 1;
  string machine_id = 2;
  bool ready = 3;
}

message HardwareSnapshotRequest {
  repeated string sections = 1; // allowlisted sections, e.g. "sensors", "wmi"
}

message HardwareSnapshot {
  google.protobuf.Timestamp captured_at = 1;
  repeated HardwareReading readings = 2;
}

message HardwareReading {
  string id = 1;
  string label = 2;
  string value = 3;
  string unit = 4;
}

message SystemFileCheckRequest {
  enum Tool { TOOL_UNSPECIFIED = 0; TOOL_DISM = 1; TOOL_SFC = 2; }
  Tool tool = 1;
  bool repair = 2;
}

message SettingsRequest {
  repeated SettingChange changes = 1; // validated setting IDs and values, never raw shell text
  string operation_id = 2;
}

message SettingChange {
  string setting_id = 1;
  string value = 2;
}

message OperationUpdate {
  string operation_id = 1;
  enum Stage { STAGE_UNSPECIFIED = 0; STAGE_ACCEPTED = 1; STAGE_RUNNING = 2; STAGE_COMPLETED = 3; STAGE_FAILED = 4; STAGE_CANCELLED = 5; }
  Stage stage = 2;
  int32 percent = 3;
  string message = 4;
  OperationResult result = 5; // populated on completion
}

message OperationResult {
  bool succeeded = 1;
  string code = 2;
  string summary = 3;
  string report = 4;
}

message ProtectedStateRequest { string name = 1; }
message ProtectedStateResponse { bytes contents = 1; }
message WriteProtectedStateRequest { string name = 1; bytes contents = 2; }
message ChangeJournalRequest { int32 limit = 1; }
message ChangeJournalResponse { repeated ChangeRecord records = 1; }
message ChangeRecord { string id = 1; google.protobuf.Timestamp changed_at = 2; string summary = 3; }
message UndoChangesRequest { repeated string change_ids = 1; }
message CancelOperationRequest { string operation_id = 1; }
```

### Protocol details to settle before implementation

- Replace broad examples/JSON payloads with strongly typed protobuf contracts where possible. Validate IDs and values against app-owned allowlists; never accept arbitrary executable names, command lines, file paths, or PowerShell from a caller. Note that `run_command` covers all 12 tools in `AdminCommandAllowlist` (not only DISM/SFC) plus Linux tools via `TryResolveLinuxTool`.
- Decide whether each operation is a unary call, server stream, or accepted operation with a separate watch/cancel method. Streaming progress is convenient while connected, but durable operations need queryable status after a client disconnect or Agent restart.
- Give **every mutating request** an idempotency/operation ID (`operation_id`). Define what a retry means so an interrupted client does not apply a fix twice.
- Use unambiguous delete semantics for protected state (e.g., `optional string json` or a dedicated `DeleteState` RPC), matching `WriteStateFileAsync(string name, string? json)` where `null` deletes the file rather than relying on empty `bytes`.
- Enforce authorization on `CancelOperation`: a standard-user caller on a restricted pipe must only be able to cancel operations it owns or is allowed to start.
- Decide whether the separate child-process pipe returned by `module_host` (`IModuleHostConnection`) stays JSON-lines or migrates to gRPC as a follow-up.
- Return structured error codes (permission denied, invalid request, busy, unsupported, OS failure, cancelled); keep localized display text in the Host.
- Explicitly set `MaxReceiveMessageSize` and `MaxSendMessageSize` on both Kestrel/gRPC server and `GrpcChannel` client. gRPC's default receive limit is **4 MiB**, which is smaller than the current **16 MiB** `MaxFrameBytes` cap. Avoid logging secrets or full protected contents.
- Define **HTTP/2 concurrency rules**: today's pipe effectively serializes requests on one stream (with job polling and a special `HandleCancellableAsync` path for `security_audit`). Because gRPC multiplexes concurrent RPCs by default, the adapter must define whether mutating handlers (`system_setting`, `machine_tweak`, `journal_*`, `state_*`, `self_update`) serialize on a lock or return `ABORTED`/`RESOURCE_EXHAUSTED` (busy).

## Selected transport: gRPC over local IPC (named pipes / Unix domain sockets)

This is Option B from the original comparison. Keep the current OS IPC boundary and caller validation, and host gRPC/HTTP/2 over Windows named pipes (and Unix domain sockets on Linux). Do not bind a TCP endpoint. ASP.NET Core Kestrel supports both named-pipe and Unix domain socket endpoints with HTTP/2; the gRPC client connects through a `SocketsHttpHandler.ConnectCallback`. The server/client integration differs from the current direct `NamedPipeServerStream` / `UnixDomainSocket` plus custom JSON framing, and must preserve peer identity checks, pipe/socket ACLs, cancellation, message limits, and the restricted standard-user policy. See Microsoft's [gRPC over named pipes guidance](https://learn.microsoft.com/aspnet/core/grpc/interprocess-namedpipes?view=aspnetcore-10.0) and [Kestrel named-pipe security notes](https://learn.microsoft.com/aspnet/core/fundamentals/servers/kestrel/security-considerations).

Before implementing the full migration, build a small transport spike with the repository's .NET 11 SDK and gRPC packages covering **both Windows and Linux**:
- On **Windows**, configure the named-pipe ACL for the actual Agent and Host identities, and specifically verify whether Kestrel's connection context lets the server enforce every existing check from [`AdminPipeProtocol.cs`](../src/RemotePCDiagnostics.Core/Session/AdminPipeProtocol.cs): `ExpectedClientPid`, `ExpectedClientExePath`, `StorePackageFamilyName` / package SID, `RequireActiveConsoleSession`, and client impersonation for `IsClientAdministrator` (which today requires reading from the pipe first).
- On **Linux**, verify Kestrel over `/run/remotepcdiagnostics/agent.sock` (mode `0666`) still exposes `SO_PEERCRED` peer PID/UID/executable verification.
- Verify message limits (16 MiB), cancellation, client disconnects, and `PublishReadyToRun` binary size/startup impact.

Microsoft's client guidance notes that some `GrpcChannel` connectivity features (including channel state tracking and client-side load balancing) are unavailable when using a custom `ConnectCallback`; RPCD should not rely on them. If the transport cannot meet the identity and authorization requirements, stop and reassess rather than moving the listener to TCP.

**Advantages:** generated typed contracts and clients; unary and streaming RPCs; retains local-only IPC access control; avoids TCP ports, loopback authentication secrets, and firewall surface.

**Costs and risks:** this changes hosting and client connection setup, introduces cross-platform spike work (Windows named pipe + Linux UDS), and the custom client connection callback has fewer channel connectivity features. Pipe ACLs alone are not enough if current client PID/user/impersonation validation is dropped.

The RPC service must keep the existing security distinctions. The restricted standard-user pipe may invoke only the `ReadOnlyOps` allowlist, which includes narrowly scoped keep-awake lease operations. Elevated or technician-authorized work must remain unavailable to that caller. The gRPC adapter should centralize the authorization check (e.g., via a gRPC server interceptor or handler guard) before invoking an operation handler.

## Admin Pipe operation inventory

Inventory based on the operation constants, `ReadOnlyOps`, and dispatch in [`AdminPipeProtocol.cs`](../src/RemotePCDiagnostics.Core/Session/AdminPipeProtocol.cs). “Standard-user pipe” means it is accepted when `RestrictStandardUsers` is enabled; it does not imply that every response is harmless in all contexts. Mutations below are authorized only through the existing elevated/technician path and their operation-specific validation.

| Operation(s) | Classification | Standard-user pipe | Behavior / migration notes |
|---|---|---:|---|
| `ping` | Read-only / health | Yes | Reports Agent availability, elevation, PID, and restricted-pipe status. Candidate unary `GetStatus`. |
| `read_sensors`, `read_drives` | Read-only / hardware inventory | Yes | Sensor and drive snapshots. Typed response messages; keep bounded result sizes. |
| `wmi_query` | Read-only / privileged data access | Yes | Must remain constrained by `WmiQueryPolicy`; don't turn namespace/WQL into unrestricted remote execution. |
| `device_encryption_support` | Read-only / security posture | Yes | Returns Device Encryption capability facts. |
| `agent_enrollment` | Read-only / identity metadata | Yes | Returns machine ID and group only; enrollment key and relay URL remain private to Agent. |
| `state_read` | Read-only / protected state | Yes | Reads only Agent-managed state filenames. Validate names against `ProtectedStateFiles.AgentManaged`; cap JSON size. |
| `journal_list` | Read-only / audit state | Yes | Reads the admin-owned undo/change journal. Cap record count and redact sensitive values if present. |
| `update_rpcd_status`, `bios_job_status`, `command_job_status` | Read-only / operation status | `update_rpcd_status` only | Polls durable update or in-memory BIOS/command jobs. Status APIs should validate job ownership/scope and return explicit not-found/expired outcomes. |
| `awake_status` | Read-only / process coordination | Yes | Reads keep-awake state. |
| `awake_acquire`, `awake_release` | Scoped coordination mutation | Yes | Changes only the Agent's keep-awake lease state, scoped to the expected client process/work ID. Keep separate from machine-configuration writes despite being in `ReadOnlyOps`. |
| `cancel` | Control / cancellation | Yes | In-band cancellation for the active cancellable request; does not start a new privileged operation. Define which request ID is canceled in the gRPC design. |
| `run_command`, `command_job_cancel` | Elevated command execution / control | No | Runs only `AdminCommandAllowlist` tools and validated arguments; long commands become jobs with status/output polling and cancellation. Never accept arbitrary executables or shell text. |
| `security_audit` | Elevated read-only audit / potentially long-running | No | Runs the elevated security audit and returns report data; cancellation currently uses `cancel`. Treat report as sensitive and size-bound it. |
| `self_update` | Agent mutation / installer lifecycle | No | Replaces/updates the Agent through the configured updater. Long timeout; can restart/disconnect the service. |
| `update_rpcd` | App installation / lifecycle mutation | No | Starts an approved app update and returns initial status; follow with `update_rpcd_status`. Requires explicit approval fields and existing update policy. |
| `module_host` | Process launch / privilege boundary | No | Starts a module host and returns a separate pipe name for its output. Preserve module allowlisting and caller/child-process checks. |
| `prepare_machine` | Machine configuration mutation | No | Secures state directories, registers the Event Log source, and performs history setup. Idempotency should be explicit. |
| `system_setting` | Machine/user configuration mutation | No | Applies one typed setting (startup, services, hibernation, Fast Startup, DNS, etc.). Keep the setting enum/value validation. |
| `machine_tweak` | Machine configuration mutation | No | Applies one typed machine-wide tweak, including policy, extension blocks, page file, or Defender exclusions. Preserve journaling and read-back. |
| `power_setting` | Machine configuration mutation | No | Narrow fallback for AC `PROCTHROTTLEMAX` only, value 0–100. Preserve strict target/value checks. |
| `agent_script` | Elevated script operation | No | Invokes a named Agent-owned script with typed arguments; scripts are screened/allowlisted. Never accept caller-supplied PowerShell text. |
| `remove_appx`, `run_uninstaller`, `set_scheduled_task` | Software/task mutation | No | Allowlisted package removal, uninstaller execution, or scheduled-task enable/disable. Keep publisher/product/task-path validation and bounded arguments. |
| `journal_add`, `journal_remove` | Audit/undo journal mutation | No | Records an app change or removes a successfully undone entry. Validate schema and IDs; preserve atomic writes. |
| `state_write` | Protected state mutation | No | Writes/deletes only managed state files. Validate names, content shape, and size. |
| `bios_suspend_bitlocker` | Security configuration mutation | No | Suspends BitLocker for one reboot on the validated system volume. Require the existing consent/authorization path and report exact outcome. |
| `bios_run_installer`, `bios_install_wua` | Firmware installation / high-impact mutation | No | Runs a verified, allowlisted vendor installer or installs a specific UEFI update. Background job with progress/status; cancellation and restart behavior need explicit semantics. |

### Cross-cutting operation properties

- **Authorization:** `ReadOnlyOps` currently contains 13 names: `ping`, `cancel`, `read_sensors`, `read_drives`, `wmi_query`, `state_read`, `journal_list`, `update_rpcd_status`, `agent_enrollment`, `device_encryption_support`, `awake_acquire`, `awake_release`, and `awake_status`. The exact allowlist should be covered by a test and remain enforced by the pipe server, not only UI visibility.
- **Framing/size:** current transport uses a 4-byte little-endian length plus UTF-8 JSON, with a 16 MiB frame cap. Preserve a documented maximum for gRPC messages/reports; don't assume generated serializers provide a safe bound.
- **Long-running work:** `run_command` and BIOS installs use job IDs/status polling so the single pipe can serve other calls. `security_audit` has in-band cancellation. Updates have status polling. The protocol inventory should decide whether gRPC uses server streams or retains accepted-job plus `GetOperation`/`CancelOperation` methods.
- **Mutations and retries:** machine tweaks, settings, installers, state and journal writes need stable operation IDs or idempotency behavior before automatic retry is added. gRPC deadlines/disconnects must not imply that a started system operation was rolled back.
- **Data handling:** report text, WMI rows, sensor facts, enrollment metadata, protected state, and change journal entries have different sensitivity. Define bounds and avoid logging payloads or secrets.

## Pros and cons of local gRPC over the existing pipe boundary

| Benefits | Costs / risks |
|---|---|
| Generated C# clients and contracts reduce hand-written request dispatch and model drift. | The named-pipe gRPC transport needs additional integration and ongoing support. |
| Unary and streaming RPCs can represent progress and cancellation more clearly. | The transport adapter must preserve ACLs, process identity checks, the restricted-user allowlist, and message limits. |
| Additive protobuf fields provide a clearer schema-evolution model than a single JSON request/response union. | Retries, deadlines, job durability, and cancellation semantics still need explicit design. |
| No TCP listener or extra loopback authentication mechanism is needed. | It still does not make the Agent publicly reachable or replace the outbound AgentHub stream. |

## Migration plan

1. **Prove the named-pipe gRPC transport** with the target .NET version. Test both ends, caller identity, ACL behavior, cancellation, disconnects, and message limits before designing the full service.
2. **Use this operation inventory** to define one typed RPC/message path for each current operation, collapsing implementation details only when semantics and authorization remain unambiguous. Do not merge local RPC definitions into `agent.proto` if that file continues to be copied to the relay/admin repository.
3. **Define `rpcd.agent.v1` contracts** and generate client/server code in a small shared contract project. Keep all existing allowlists and per-operation privilege checks in the Agent.
4. **Implement a thin adapter** over existing Agent operation handlers. Keep OS-specific logic, validation, audit logging, and change-journal behavior in existing code. Do not duplicate operations in the gRPC layer.
5. **Test security and failure behavior:** ACL/auth rejection, wrong caller, malformed/oversized payload, deadlines, duplicate operation IDs, cancellation, Agent restart during an operation, client disconnect, and partial stream writes.
6. **Switch Host callers** behind the existing elevated-command abstraction, then remove the old pipe protocol and old client code after all callers and tests (including Linux) have migrated. Because the Agent ships separately from the Microsoft Store MSIX package, decide before rollout whether a temporary dual-protocol window is required or whether older Hosts/Agents surface a clear version-mismatch/update-required error.
7. **Update deployment/docs** (including updating [`architecture.md`](architecture.md) where the Agent TFM is still listed as `net10.0-windows`) and verify the installer, Windows service recovery, Linux systemd unit, shutdown ordering, upgrades, and clean uninstall. The Agent's outbound `AgentHub.Connect` reconnect/outbox behavior remains in place.

## Decision

Proceed with a **local Agent gRPC service transported over Windows named pipes (and Unix domain sockets on Linux)**. Keep the existing outbound `AgentHub.Connect` client for relay communication. The cross-platform transport spike is a prerequisite: if the chosen implementation cannot preserve named-pipe peer identity/impersonation, ACL security, or Linux `SO_PEERCRED` verification with supported libraries, revisit the design before implementation. The elevated Agent remains the authority for authorization, consent ceilings, audit history, and allowlisted operations.
