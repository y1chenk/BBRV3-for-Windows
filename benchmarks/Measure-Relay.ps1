#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Idle','NativeCubic','BBRv3','Matrix')][string]$Mode,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [ipaddress]$Peer,
    [ValidateRange(1,65535)][int]$Port = 5201,
    [ValidateRange(1,128)][int]$Flows = 1,
    [ValidateRange(5,3600)][int]$Seconds = 60,
    [ValidateRange(0,120)][int]$Warmup = 5,
    [ValidateRange(0,300)][int]$LabRttMs = 0,
    [ValidateRange(0,5)][double]$LabLossPercent = 0,
    [string]$Iperf = 'iperf3',
    [uri]$Metrics = 'http://127.0.0.1:9090/metrics',
    [ValidateRange(100,5000)][int]$SampleMilliseconds = 500,
    [switch]$Etw
)
$ErrorActionPreference = 'Stop'
if (Test-Path -LiteralPath $OutputDirectory) { throw "Use a new output directory for each run" }
$dest = (New-Item -Type Directory -Path $OutputDirectory).FullName
function Write-Json($Name, $Data) {
    ConvertTo-Json -InputObject $Data -Depth 12 | Set-Content -LiteralPath (Join-Path $dest $Name) -Encoding UTF8
}
if ($Mode -eq 'Matrix') {
    $rows = foreach ($cpus in 2,4,8,16,32,64,128,256) {
        foreach ($gbps in 1,2.5,10,25,40,100,200,400,800) {
            foreach ($rtt in 1,50,100,300) {
                foreach ($loss in 0,1,2,5) {
                    foreach ($streams in 1,16) {
                        [pscustomobject]@{LogicalProcessors=$cpus; LinkGbps=$gbps; RttMs=$rtt; LossPercent=$loss; Flows=$streams}
                    }
                }
            }
        }
    }
    $rows | Export-Csv -LiteralPath (Join-Path $dest 'plan.csv') -NoTypeInformation
    return
}
if ($Mode -ne 'Idle' -and (!$Peer -or $Peer.AddressFamily -ne 'InterNetwork')) { throw 'Specify an IPv4 peer' }
if ($Mode -eq 'BBRv3' -and !$Metrics.IsLoopback) { throw 'Use local relay telemetry' }

function Get-HostCounters {
    $nic = @(Get-NetAdapterStatistics | Select-Object Name,ReceivedUnicastPackets,SentUnicastPackets,
        ReceivedDiscardedPackets,OutboundDiscardedPackets,ReceivedPacketErrors,OutboundPacketErrors)
    $tcp = Get-CimInstance Win32_PerfRawData_Tcpip_TCPv4
    $system = Get-CimInstance Win32_PerfRawData_PerfOS_System
    [ordered]@{utc=[DateTime]::UtcNow.ToString('o'); monotonic_s=([Diagnostics.Stopwatch]::GetTimestamp() / [Diagnostics.Stopwatch]::Frequency); nic=$nic
        native_tcp_v4_retrans=$tcp.SegmentsRetransmittedPersec
        host_context_switches=$system.ContextSwitchesPersec}
}

$profiles = @{}
foreach ($profile in Get-NetTCPSetting) { $profiles[[string]$profile.SettingName] = [string]$profile.CongestionProvider }
$processes = @(Get-Process -Name bbr3-edge-relay -ErrorAction SilentlyContinue)
if ($Mode -eq 'NativeCubic' -and $processes.Count) { throw 'Native trial requires the relay stopped' }
if ($Mode -eq 'BBRv3' -and $processes.Count -ne 1) { throw 'Start one relay instance for the BBRv3 trial' }
$relay = $processes | Select-Object -First 1
if ($relay -and !('RelayBenchmarkCycles' -as [type])) {
    Add-Type @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
public static class RelayBenchmarkCycles {
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool QueryProcessCycleTime(IntPtr process, out ulong count);
    public static ulong Read(IntPtr process) {
        ulong value;
        if (!QueryProcessCycleTime(process, out value)) throw new Win32Exception();
        return value;
    }
}
'@
}
$inventory = [ordered]@{mode=$Mode; peer=[string]$Peer; port=$Port; flows=$Flows; seconds=$Seconds; warmup=$Warmup; sample_ms=$SampleMilliseconds
    requested_lab_rtt_ms=$LabRttMs; requested_lab_loss_percent=$LabLossPercent; tcp_templates=$profiles
    os=(Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,BuildNumber)
    cpu=@(Get-CimInstance Win32_Processor | Select-Object Name,NumberOfLogicalProcessors,NumberOfCores)
    adapters=@(Get-NetAdapter | Select-Object Name,ifIndex,Status,LinkSpeed,DriverVersion)}
if ($Mode -ne 'Idle') {
    $tool = (Get-Command $Iperf -CommandType Application).Source
    $inventory['iperf_version'] = @(& $tool --version)
    if ($LASTEXITCODE -ne 0) { throw 'iperf3 --version failed' }
    $inventory['iperf_sha256'] = (Get-FileHash -LiteralPath $tool).Hash
}
if ($relay) {
    $inventory['relay_pid'] = $relay.Id
    $inventory['relay_sha256'] = (Get-FileHash -LiteralPath $relay.Path).Hash
}
Write-Json 'environment.json' $inventory
$proof = @{}
$instance = 'Bbr3Bench' + [guid]::NewGuid().ToString('N')
$recording = $false
$client = $null
$sampled = $false
try {
    if ($Etw) {
        & wpr -start GeneralProfile -filemode -instancename $instance
        if ($LASTEXITCODE -ne 0) { throw 'WPR start failed' }
        $recording = $true
    }
    Write-Json 'counters-start.json' (Get-HostCounters)
    $sampled = $true
    $wall = [Diagnostics.Stopwatch]::StartNew()
    $relayCpuStart = if ($relay) { $relay.TotalProcessorTime.TotalSeconds }
    if ($Mode -ne 'Idle') {
        $client = Start-Process -FilePath $tool -WindowStyle Hidden -PassThru -ArgumentList @(
            '-4','-c',[string]$Peer,'-p',$Port,'-P',$Flows,'-O',$Warmup,'-t',$Seconds,'-J') `
            -RedirectStandardOutput (Join-Path $dest 'iperf.json') -RedirectStandardError (Join-Path $dest 'iperf.stderr')
    }
    do {
        if ($client -and $Mode -eq 'NativeCubic') {
            foreach ($conn in Get-NetTCPConnection -OwningProcess $client.Id -RemoteAddress ([string]$Peer) -RemotePort $Port -State Established -ErrorAction SilentlyContinue) {
                $proof["$($conn.LocalAddress):$($conn.LocalPort)"] = $profiles[[string]$conn.AppliedSetting]
            }
        }
        $sample = [ordered]@{utc=[DateTime]::UtcNow.ToString('o'); elapsed_s=$wall.Elapsed.TotalSeconds
            logical_cpu=@(Get-CimInstance Win32_PerfFormattedData_Counters_ProcessorInformation |
                Where-Object Name -NotMatch '_Total' | Select-Object Name,PercentProcessorTime)}
        if ($relay) {
            $relay.Refresh()
            if ($relay.HasExited) { throw 'Relay exited during measurement' }
            $sample['relay_cpu_seconds'] = $relay.TotalProcessorTime.TotalSeconds
            $sample['relay_private_bytes'] = $relay.PrivateMemorySize64
            $sample['relay_process_cycles'] = [RelayBenchmarkCycles]::Read($relay.Handle)
        }
        if ($Mode -eq 'BBRv3') {
            $sample['metrics'] = Invoke-RestMethod -Uri $Metrics -TimeoutSec 2
            foreach ($flow in $sample.metrics.flows) {
                if ($flow.remote -eq "${Peer}:$Port" -and [uint64]$flow.acked_payload_bytes -gt 0 -and $flow.bbr_state -ne 'Handshake') {
                    $proof[$flow.local] = 'BBRv3'
                }
            }
        }
        ($sample | ConvertTo-Json -Depth 12 -Compress) | Add-Content -LiteralPath (Join-Path $dest 'samples.jsonl') -Encoding UTF8
        if ($client -and $client.HasExited) { break }
        if ($wall.Elapsed.TotalSeconds -ge ($Seconds + $Warmup + 45) -and $client) { throw 'iperf3 exceeded the run deadline' }
        $pause = if ($client) { $SampleMilliseconds } else { [Math]::Min($SampleMilliseconds, [Math]::Max(0, [int](($Seconds - $wall.Elapsed.TotalSeconds) * 1000))) }
        if ($pause -gt 0) { Start-Sleep -Milliseconds $pause }
    } while (($client -and !$client.HasExited) -or (!$client -and $wall.Elapsed.TotalSeconds -lt $Seconds))
    $duration = $wall.Elapsed.TotalSeconds
    $result = [ordered]@{elapsed_s=$duration; controller_verified=$false}
    if ($relay) {
        $relay.Refresh()
        $result['relay_cpu_percent_one_logical_cpu'] = 100 * ($relay.TotalProcessorTime.TotalSeconds - $relayCpuStart) / $duration
    }
    if ($client) {
        $client.WaitForExit()
        if ($client.ExitCode -ne 0) { throw "iperf3 exited $($client.ExitCode)" }
        $record = Get-Content -Raw -LiteralPath (Join-Path $dest 'iperf.json') | ConvertFrom-Json
        if ($record.error -or !($record.end.sum_received.bytes -gt 0)) { throw "Missing receiver result: $($record.error)" }
        $expected = if ($Mode -eq 'NativeCubic') { 'CUBIC' } else { 'BBRv3' }
        $streams = @($record.start.connected)
        $verified = @($streams | Where-Object {
            $_.remote_host -eq [string]$Peer -and $_.remote_port -eq $Port -and
            $proof["$($_.local_host):$($_.local_port)"] -eq $expected
        })
        $result['receiver_goodput_bps'] = $record.end.sum_received.bits_per_second
        $result['receiver_payload_bytes'] = $record.end.sum_received.bytes
        $result['iperf_sender_retransmits'] = $record.end.sum_sent.retransmits
        $result['verified_data_streams'] = $verified.Count
        $result['controller_verified'] = $streams.Count -eq $Flows -and $verified.Count -eq $Flows
        $result['connection_evidence'] = $proof
    }
    Write-Json 'result.json' $result
    if ($client -and !$result.controller_verified) { throw 'Incomplete per-stream controller evidence. Exclude this run from A/B summaries.' }
} finally {
    try {
        if ($client -and !$client.HasExited) { $client.Kill(); $client.WaitForExit() }
        if ($sampled) { Write-Json 'counters-end.json' (Get-HostCounters) }
    } finally {
        if ($recording) {
            & wpr -stop (Join-Path $dest 'cpu.etl') -instancename $instance
            if ($LASTEXITCODE -ne 0) { Write-Warning "WPR could not finalize session $instance" }
        }
    }
}
