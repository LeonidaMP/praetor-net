#requires -Version 5.1
<#
.SYNOPSIS
  Run pnet-mcp through an SSH local-forward to a remote Praetor admin API.

.DESCRIPTION
  The pnet admin listener is loopback-only. This wrapper opens
  ssh -N -L <local>:127.0.0.1:<remote> and then runs pnet-mcp on stdio.
  The MCP client owns this process and its stdio.

  Set PRAETOR_SERVER_TOKEN in the environment before starting the client.
  Do not put the token in a command line or in a committed config file.
#>
[CmdletBinding()]
param(
    [string]$SshTarget = "root@192.34.102.143",
    [string]$SshKey = "$HOME/.ssh/praetor_deploy",
    [int]$LocalPort = 39012,
    [int]$RemotePort = 39002,
    [int]$MaxPlayers = 2048,
    [switch]$ReadOnly,
    [string]$McpPath = (Join-Path (Split-Path -Parent $PSScriptRoot) "target\release\pnet-mcp.exe")
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Quote-Argument {
    param([string]$Value)
    # Start-Process joins array elements without adding quotes. Quote values
    # that can contain spaces, such as the user's SSH key path.
    return '"' + $Value.Replace('"', '\"') + '"'
}

function Test-LocalPortFree {
    param([int]$Port)
    $listener = $null
    try {
        $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, $Port)
        $listener.Start()
        return $true
    } catch {
        return $false
    } finally {
        if ($listener) { $listener.Stop() }
    }
}

if ([string]::IsNullOrWhiteSpace($env:PRAETOR_SERVER_TOKEN)) {
    throw "PRAETOR_SERVER_TOKEN is not set. Export the admin token in this process environment first."
}
if ($LocalPort -lt 1 -or $LocalPort -gt 65535 -or $RemotePort -lt 1 -or $RemotePort -gt 65535) {
    throw "LocalPort and RemotePort must be between 1 and 65535."
}
if (-not (Test-Path -LiteralPath $SshKey)) {
    throw "SSH key not found: $SshKey"
}
if (-not (Test-Path -LiteralPath $McpPath)) {
    throw "pnet-mcp not found: $McpPath. Build it with: cargo build -p pnet-mcp --release"
}
if ($MaxPlayers -lt 1) {
    throw "MaxPlayers must be at least 1."
}
if ($SshTarget.StartsWith("-")) {
    throw "SshTarget must not start with '-'."
}
if (-not (Get-Command ssh -ErrorAction SilentlyContinue)) {
    throw "ssh was not found on PATH."
}
if (-not (Test-LocalPortFree $LocalPort)) {
    throw "Local port $LocalPort is already in use; choose -LocalPort or stop the other listener."
}

$logBase = Join-Path ([IO.Path]::GetTempPath()) ("pnet-mcp-tunnel-{0}" -f $PID)
$stdoutLog = "$logBase.out.log"
$stderrLog = "$logBase.err.log"
$sshArgs = @(
    "-i", (Quote-Argument $SshKey),
    "-o", "IdentitiesOnly=yes",
    "-o", "ExitOnForwardFailure=yes",
    "-N",
    "-L", ("{0}:127.0.0.1:{1}" -f $LocalPort, $RemotePort),
    (Quote-Argument $SshTarget)
)

$ssh = $null
try {
    $ssh = Start-Process -FilePath "ssh" -ArgumentList $sshArgs -PassThru -WindowStyle Hidden `
        -RedirectStandardOutput $stdoutLog -RedirectStandardError $stderrLog

    $deadline = (Get-Date).AddSeconds(15)
    $ready = $false
    while ((Get-Date) -lt $deadline) {
        $ssh.Refresh()
        if ($ssh.HasExited) { break }
        $client = [Net.Sockets.TcpClient]::new()
        try {
            $client.Connect("127.0.0.1", $LocalPort)
            $ready = $true
            break
        } catch {
            Start-Sleep -Milliseconds 250
        } finally {
            $client.Dispose()
        }
    }
    if (-not $ready) {
        $detail = ""
        if (Test-Path -LiteralPath $stderrLog) {
            $detail = (Get-Content -LiteralPath $stderrLog -Raw -ErrorAction SilentlyContinue)
        }
        throw "SSH tunnel did not become ready on 127.0.0.1:$LocalPort. $detail"
    }

    $mcpArgs = @(
        "--admin-url", ("http://127.0.0.1:{0}" -f $LocalPort),
        "--max-players", "$MaxPlayers"
    )
    if ($ReadOnly) { $mcpArgs += "--read-only" }
    & $McpPath @mcpArgs
    exit $LASTEXITCODE
} finally {
    if ($ssh -and -not $ssh.HasExited) {
        Stop-Process -Id $ssh.Id -Force -ErrorAction SilentlyContinue
    }
    Remove-Item -LiteralPath $stdoutLog, $stderrLog -Force -ErrorAction SilentlyContinue
}
