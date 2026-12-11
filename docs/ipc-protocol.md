# BBR3 Edge Relay — Local Named Pipe IPC Protocol (v1)

## 1. Transport & Security Boundary
- **Pipe Name:** `\\.\pipe\Bbr3EdgeRelay.Control.v1`
- **Remote Rejection:** Created with `PIPE_REJECT_REMOTE_CLIENTS` (`CreateNamedPipeW`); no network or SMB client can connect.
- **Access Control (SDDL):** `D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)` — allows LocalSystem, Built-in Administrators, and local interactive authenticated users only.
- **Server-Side Authorization:** Every incoming connection is inspected via `GetNamedPipeClientProcessId` + `OpenProcessToken` + `GetTokenInformation(TokenElevation)`.
  - **Read-only operations** (`Handshake`, `GetOverviewSnapshot`, `GetTimeseries`, `GetNicInventory`, `QueryFlows`, `GetConfigDocument`, `PreviewConfigDiff`, `GetHardwareRecommendations`, `ListProfiles`, `QueryLogs`, `ExportDiagnostics`, `PollSevereAlerts`, `CheckForUpdates`) are permitted for unprivileged local users.
  - **Mutating / control operations** (`SetServiceRunning`, `ApplyConfigTransaction`, `ConfirmPendingRestart`, `UpsertRule`, `DeleteRule`, `ReorderRules`, `ApplyPerformanceProfile`, `SwitchNamedProfile`, `SaveNamedProfile`, `DeleteNamedProfile`, `ResetDefaultConfig`, `IssueAdminSessionToken`) require either an elevated client token or a PID-bound, time-limited (15 min) session token minted by `bbr3-helper.exe`.

## 2. Binary Framing
Every request and response is wrapped in a 12-byte little-endian header followed by a UTF-8 JSON `IpcEnvelope<T>` payload:

| Offset | Size | Field | Value / Constraint |
|---|---|---|---|
| `0` | 4 B | `magic` | `0x33524242` (`"BBR3"`) |
| `4` | 4 B | `protocol_version` | `1` (mismatch returns `ProtocolVersionMismatch`) |
| `8` | 4 B | `payload_len` | `0..=4_194_304` (4 MiB hard cap enforced before allocation) |
| `12` | `payload_len` | `payload` | UTF-8 JSON `IpcEnvelope<IpcRequest>` or `IpcEnvelope<IpcResponse>` |

## 3. Audit & Error Semantics
- Every mutating request and every rejected `PERMISSION_DENIED` attempt is recorded in `LogSink` with timestamp, caller PID/actor, operation name, old/new `ConfigVersion`, and outcome (with any `token=` values automatically redacted).
- Configuration writes carry `expected_version: ConfigVersion`; concurrent external CLI or manual `config.toml` modifications increment the version and return `VERSION_CONFLICT` instead of silently clobbering changes.
