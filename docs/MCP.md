# Agent MCP tunnel pipeline

`pnet-mcp` is a small stdio [Model Context Protocol](https://modelcontextprotocol.io/)
server for operating a PRAETOR NET shard. It has its own tool set for network
protection and development maintenance. It is separate from the old GNS
`leonida-mp mcp` command and it does not start or stop the game server.

The MCP process talks only to the loopback admin API. A remote operator uses an
SSH local-forward, so the admin port is never opened on the public interface.

```text
MCP client
   │ stdio (JSON-RPC)
pnet-mcp
   │ HTTP 127.0.0.1:<local-port>
SSH local-forward  ── encrypted ──>  remote 127.0.0.1:39002
                                         │
                                    pnet-server admin API
```

## Safety model

- The admin listener must stay on `127.0.0.1`. The MCP client refuses a URL
  that is not a plain `http://` origin.
- The bearer token comes from `PRAETOR_SERVER_TOKEN`. It is never a command
  line argument, never written to the repository and never returned by a tool.
- The MCP server has no shell, file, process or generic HTTP tool. Each tool maps
  to one admin route.
- Mutating tools are explicit. They are rejected and omitted from
  `tools/list` when the process starts with `--read-only`.
- Player output comes from the admin view, which does not include IP addresses.
- The guard is an admin-level protection check: health, tick, capacity,
  anti-cheat counters and join policy. It is not a packet capture or a DDoS
  scrubbing engine. Use a firewall and a scrubbing layer in front of the shard.

## Build and run locally

```bash
cd praetor-net
cargo build -p pnet-mcp --release
```

Set the admin token in the environment of the MCP client. Do not paste it into
a shell history or a committed configuration file.

```powershell
$env:PRAETOR_SERVER_TOKEN = "<admin token from the server host>"
.\target\release\pnet-mcp.exe --admin-url http://127.0.0.1:39002 --max-players 2048
```

The server must have been started with its admin listener on the same loopback
port, for example:

```bash
pnet-server serve --admin-bind 127.0.0.1 --admin-port 39002
```

Set `--max-players` to the shard's configured `--sessions` value. The default
is 8192, the most a shard can have. The guard uses this value for its capacity finding.

Use `--read-only` for an observer or an AI agent that should only inspect the
shard. The tool catalog then contains only read-only tools:

```powershell
.\target\release\pnet-mcp.exe --admin-url http://127.0.0.1:39002 --read-only
```

## Tunnel pipeline for a remote shard

[`scripts/pnet-mcp-tunnel.ps1`](../scripts/pnet-mcp-tunnel.ps1) starts an SSH
local-forward and then runs `pnet-mcp` on the same stdio streams. The MCP client
sees one command; the wrapper cleans up SSH when the client closes the pipe.

```powershell
cd praetor-net
cargo build -p pnet-mcp --release
$env:PRAETOR_SERVER_TOKEN = "<admin token>"
.\scripts\pnet-mcp-tunnel.ps1 `
    -SshTarget root@192.34.102.143 `
    -SshKey "$HOME\.ssh\praetor_deploy" `
    -LocalPort 39012 `
    -RemotePort 39002 `
    -MaxPlayers 2048
```

The equivalent raw tunnel, for a client that manages SSH itself, is:

```bash
ssh -i ~/.ssh/praetor_deploy -o IdentitiesOnly=yes -o ExitOnForwardFailure=yes \
    -N -L 39012:127.0.0.1:39002 root@192.34.102.143
```

Then point the client at `http://127.0.0.1:39012`.

An MCP client configuration is normally:

```json
{
  "mcpServers": {
    "praetor-net": {
      "command": "powershell.exe",
      "args": [
        "-NoProfile",
        "-ExecutionPolicy", "Bypass",
        "-File", "C:\\path\\to\\praetor-net\\scripts\\pnet-mcp-tunnel.ps1"
      ],
      "env": {
        "PRAETOR_SERVER_TOKEN": "<set in the client secret store, not in a commit>"
      }
    }
  }
}
```

Add `-ReadOnly` to the wrapper for an observer. Set `-MaxPlayers` to the
shard's configured session cap. Build `target\release\pnet-mcp.exe` first, or
pass `-McpPath` to the wrapper.
The wrapper waits up to 15 seconds for the local port before it starts the MCP
server.

## Tools

| Tool | Access | Purpose |
| --- | --- | --- |
| `pnet_health` | read | Health, tick, players, vehicles, NPCs and anti-cheat counters. |
| `pnet_players` | read | Connected-player admin view. No IP addresses. |
| `pnet_vehicles` | read | Current vehicle snapshots. |
| `pnet_join_policy` | read | Allowlist-only mode plus allow/block counts. |
| `pnet_net_guard` | read | Health, capacity, tick, anti-cheat and join-policy findings with a severity. |
| `pnet_tunnel_probe` | read | Admin reachability and latency through the tunnel. |
| `pnet_audit_tail` | read | Latest admin audit entries for maintenance and incident review. |
| `pnet_kick` | write | Kick one player by numeric id, with an optional reason. |
| `pnet_ban` | write | Disconnect and block one player by numeric id. |
| `pnet_allow` | write | Allow a player name through the join policy. |
| `pnet_block` | write | Block a player name and disconnect matching sessions. |
| `pnet_maintenance` | write | Enable or disable allowlist-only joining. Existing sessions stay online. |

Typical guard-first flow:

1. `pnet_tunnel_probe` confirms that the SSH forward and token work.
2. `pnet_net_guard` returns `status: ok`, `attention` or `critical` and a
   `findings` list.
3. Inspect `pnet_players`, `pnet_vehicles` or `pnet_audit_tail` before acting.
4. Use `pnet_kick`, `pnet_ban`, `pnet_allow` or `pnet_block` only for a named
   player id or name, with a reason.
5. Use `pnet_maintenance` to lock new joins while work is in progress, then
   disable it when the shard is ready.

`pnet_audit_tail` accepts `{"lines": 50}` and returns at most 200 entries.
It reads the same admin audit file used for kick, ban and policy changes.

`pnet_maintenance` does not kick existing players. To drain a shard, first use
the existing join policy and moderation tools; this MCP deliberately has no
"stop server" or "restart server" command.

## Admin API additions

`GET /v1/joins` returns the current admission state used by `pnet_join_policy`
and `pnet_maintenance`:

```json
{"ok": true, "allowlist_only": false, "allowed": 2, "blocked": 1}
```

The existing POST routes remain the only way to change the policy:

- `POST /v1/joins/allow` with `{"name": "...", "reason": "..."}`
- `POST /v1/joins/block` with `{"name": "...", "reason": "..."}`
- `POST /v1/joins/allowlist-mode` with `{"enabled": true}`

`GET /v1/audit?lines=50` returns recent audit entries (maximum 200). It is
read-only and uses the same bearer token as the other admin routes.

## MCP methods

The server implements `initialize`, `tools/list`, `tools/call`, `ping` and
`shutdown` over JSON-RPC 2.0 on stdio, with MCP protocol version `2024-11-05`.
All tool calls return MCP `content` plus `structuredContent`; a failed tool call
returns `isError: true` and a short message.

## Checks

```bash
cd praetor-net
cargo test -p pnet-mcp
cargo test -p pnet-server
```

The MCP tests cover the URL policy, bearer authentication, admin errors, tool
registration, read-only catalog filtering, read-only rejection, argument
validation, guard success and guard fail-closed behavior. Build `pnet-server`
with the new admin routes before you deploy the binary.
