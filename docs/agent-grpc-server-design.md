# RPCD agent as a gRPC server

## Purpose

This document describes a possible change to the elevated RPCD Agent so the desktop Host calls it through a gRPC API instead of the current Admin Named Pipe protocol. It covers the local privilege boundary and the protocol shape. It is a design proposal; it does not change the agent or its wire protocols.

## Current architecture

RPCD has two separate agent communication paths today:

1. **Host to elevated Agent on the same PC:** the user-mode Host sends privileged work to the Agent through the ACL-secured Windows Admin Named Pipe (`AdminPipeProtocol`). This covers WMI, sensors, DISM/SFC, system repairs and settings, protected state, the change journal, and BIOS work. The Host is intentionally not elevated.
2. **Agent to relay:** the Agent is already a gRPC **client**. It makes an outbound TLS connection to `AgentHub.Connect`, a long-lived bidirectional stream described in [`src/RemotePCDiagnostics.Agent/Protos/agent.proto`](../src/RemotePCDiagnostics.Agent/Protos/agent.proto). It sends hello/heartbeat/progress/outbox messages and receives relay commands.

“Convert the Agent into a gRPC server” should mean replacing path 1 with a **local gRPC service hosted by the Agent**. It should not mean exposing a listener on the PC's public network interface. Keep the existing outbound AgentHub connection for relay communication: NATs and endpoint firewalls commonly allow outbound HTTPS but block inbound connections, and the relay already brokers remote commands.

## Proposed shape

The elevated Agent hosts a local `AgentControl` service. The Host is its client. The existing Admin Named Pipe is the transport/security boundary being considered for replacement; the remote `AgentHub` protocol remains separate and unchanged in this design.

```text
Remote admin site
       | existing TLS gRPC session (outbound)
       v
Relay <---- AgentHub.Connect ---- Elevated Agent
                                     ^
                       local gRPC    |
                                     v
                              User-mode Host
```

The local service should expose typed operations, not a generic command/shell endpoint. Long-running work should return a request ID and publish typed progress. The Host should persist or display results through its existing diagnostics/result services; the Agent remains responsible for privileged OS access and should not become a second UI or result database.

## Example protocol definition

This is a starting point, not a complete inventory of every `AdminPipeProtocol` operation. Split the service into focused files/packages as the method inventory settles. Keep request/response fields explicit and additive; reserve removed field numbers and names.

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

- Replace broad examples such as `sections`, `settings`, and journal records with the existing strongly typed contracts where possible. Validate IDs and values against app-owned allowlists; never accept arbitrary executable names, command lines, file paths, or PowerShell from a caller.
- Decide whether each operation is a unary call, server stream, or accepted operation with a separate watch/cancel method. Streaming progress is convenient while connected, but durable operations need queryable status after a client disconnect or Agent restart.
- Give mutating requests an idempotency/operation ID. Define what a retry means so an interrupted client does not apply a fix twice.
- Return structured error codes (permission denied, invalid request, busy, unsupported, OS failure, cancelled); keep localized display text in the Host.
- Bound request and report sizes. For large reports or binary state, define explicit limits and avoid logging secrets or full protected contents.

## Transport and security

The main design decision is the local gRPC transport. The current named pipe has security properties that must not be lost: a restrictive ACL, caller identity checks, and protection against an untrusted local process impersonating the Host.

### Option A: gRPC over loopback HTTP/2

The Agent binds only to loopback on a dynamically assigned port and the Host discovers the endpoint through an ACL-protected rendezvous mechanism. Authenticate each call with a short-lived, per-install secret or a stronger local identity handshake; validate the caller process/user and apply the existing operation authorization rules. Use TLS or an authenticated local channel, and reject non-loopback peers.

**Advantages:** standard gRPC tooling, generated clients, HTTP/2 streaming, familiar diagnostics, easy use from .NET and other languages.

**Costs and risks:** a listening socket, endpoint discovery, port lifecycle and race handling, local authentication/key protection, TLS/certificate handling, and firewall/binding mistakes. Loopback alone is not authentication: any local process can usually connect to a loopback port.

### Option B: gRPC over Windows named pipes

Keep the existing named-pipe ACL boundary and carry HTTP/2/gRPC over it using a supported .NET transport or a maintained custom `SocketsHttpHandler.ConnectCallback`/server transport.

**Advantages:** preserves the local-only IPC shape and avoids a TCP listener; can preserve OS-level pipe ACL enforcement.

**Costs and risks:** gRPC's normal server hosting path is HTTP/2 over sockets; named-pipe hosting/client integration needs a compatible transport on both sides and careful support/version testing. Custom transport code adds maintenance and interoperability constraints. Confirm the supported ASP.NET Core and Grpc.Net.Client APIs for the selected .NET version before choosing this option.

### Option C: keep the named pipe

Retain `AdminPipeProtocol` unless gRPC's generated contracts or streaming materially simplify the local API. The remote AgentHub link is already gRPC, so converting the local link is not required to make the Agent participate in gRPC remotely.

**Advantages:** no new local listener or transport dependency; current identity/ACL behavior remains; lowest migration risk.

**Costs:** custom framing/serialization and request/response dispatch remain; protocol evolution and streaming may be less ergonomic than generated gRPC clients.

## Pros and cons of the conversion

| Benefits | Costs / risks |
|---|---|
| Generated C# clients and service contracts reduce hand-written message dispatch and type drift. | The current pipe is a local security boundary; gRPC does not automatically preserve its ACL and peer identity guarantees. |
| First-class unary and streaming RPCs fit progress reporting and cancellation. | Hosting, reconnects, deadlines, retries, health checks, and operation durability need explicit design. |
| Easier to add clients in another language if a supported local transport is selected. | More runtime/configuration surface and dependencies; .NET gRPC local-server deployment must be tested on supported Windows versions. |
| Protocol can be versioned with package names and additive protobuf fields. | Schema evolution still needs compatibility policy; field numbers and enum values cannot be casually reused. |
| Aligns local calls conceptually with the existing AgentHub gRPC client. | It does not make the agent reachable through NAT or remove the need for the relay's outbound AgentHub stream. |

## Migration plan

1. **Inventory and classify** every AdminPipe operation: read-only vs mutation, required privilege, caller/consent requirements, payload size, timeout, cancellation, and whether it must survive reconnect/restart.
2. **Choose transport and threat model** before writing the server. Require a documented test that an unauthorized local process cannot invoke privileged RPCs. Keep the service bound to local IPC only.
3. **Define `rpcd.agent.v1` contracts** and generate client/server code in a small shared contract project. Do not put the local service into `agent.proto` if that file continues to be copied to the relay/admin repository; keep local and relay contracts separately owned.
4. **Implement a thin adapter** over existing Agent operation handlers. Keep OS-specific logic, validation, audit logging, and change-journal behavior in existing code. Do not duplicate operations in the gRPC layer.
5. **Test security and failure behavior:** ACL/auth rejection, wrong caller, malformed/oversized payload, deadlines, duplicate operation IDs, cancellation, Agent restart during an operation, client disconnect, and partial stream writes.
6. **Switch Host callers** behind the existing elevated-command abstraction, then remove the old pipe protocol and old client code after all callers and tests have migrated. No dual protocol is required unless a release/update rollout policy explicitly demands one.
7. **Update deployment/docs** and verify the installer, Windows service recovery, shutdown ordering, upgrades, and clean uninstall. The Agent's outbound `AgentHub.Connect` reconnect/outbox behavior remains in place.

## Recommendation

Start by deciding whether the goal is generated contracts/streaming or a remotely addressable agent. If it is the former, evaluate local gRPC against the security and transport costs and keep the service strictly local. If it is the latter, do not expose an inbound server on client PCs: continue using the Agent's outbound `AgentHub.Connect` stream and add typed relay commands there. In either case, keep the elevated Agent's authorization, consent ceiling, audit trail, and allowlisted operations as the authority.
