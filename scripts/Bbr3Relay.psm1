#requires -Version 5.1

function Resolve-Bbr3Executable {
    param([string]$ExePath)

    if ($ExePath) {
        $file = Get-Item -LiteralPath $ExePath -ErrorAction Stop
        if ($file -isnot [System.IO.FileInfo] -or $file.Extension -ine '.exe') {
            throw "Expected an executable file at $ExePath"
        }
        return $file.FullName
    }

    $root = Split-Path -Parent $PSScriptRoot
    foreach ($path in @(
        (Join-Path $PSScriptRoot 'bbr3-edge-relay.exe'),
        (Join-Path $root 'bbr3-edge-relay.exe'),
        (Join-Path $root 'target/x86_64-pc-windows-msvc/release/bbr3-edge-relay.exe')
    )) {
        if (Test-Path -LiteralPath $path -PathType Leaf) {
            return $path
        }
    }

    (Get-Command bbr3-edge-relay.exe -CommandType Application -ErrorAction Stop |
        Select-Object -First 1).Source
}

function ConvertTo-Bbr3ProcessArgument {
    param([AllowEmptyString()][string]$Argument)

    # Older .NET accepts a single command line. Escape quotes and backslashes
    # according to the Windows argument parser before adding the outer quotes.
    $escaped = [regex]::Replace($Argument, '(\\*)"', '$1$1\"')
    $escaped = [regex]::Replace($escaped, '(\\+)\z', '$1$1')
    '"' + $escaped + '"'
}

function Invoke-Bbr3Json {
    param([string]$ExePath, [string[]]$Arguments)

    $start = [System.Diagnostics.ProcessStartInfo]::new()
    $start.FileName = Resolve-Bbr3Executable $ExePath
    $start.Arguments = (@($Arguments + '--json') | ForEach-Object {
        ConvertTo-Bbr3ProcessArgument $_
    }) -join ' '
    $start.WorkingDirectory = (Get-Location -PSProvider FileSystem).ProviderPath
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $start.StandardErrorEncoding = [System.Text.Encoding]::UTF8

    $process = [System.Diagnostics.Process]::Start($start)
    try {
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        $process.WaitForExit()
        $output = $stdout.GetAwaiter().GetResult()
        $diagnostics = $stderr.GetAwaiter().GetResult().Trim()
        if ($process.ExitCode -ne 0) {
            if (!$diagnostics) { $diagnostics = $output.Trim() }
            throw "bbr3-edge-relay exited with code $($process.ExitCode). $diagnostics"
        }
        if (!$output.Trim()) {
            throw 'bbr3-edge-relay returned an empty JSON response.'
        }
        $output | ConvertFrom-Json -ErrorAction Stop
    } finally {
        $process.Dispose()
    }
}

function Get-Bbr3NicCapability {
    [CmdletBinding()]
    param([string]$ExePath, [switch]$CheckXdp)

    $command = @('probe')
    if ($CheckXdp) { $command += '--check-xdp' }
    Invoke-Bbr3Json -ExePath $ExePath -Arguments $command
}

function Start-Bbr3Relay {
    [CmdletBinding(SupportsShouldProcess)]
    param([string]$ExePath)

    if ($PSCmdlet.ShouldProcess('bbr3-edge-relay', 'Start service')) {
        Invoke-Bbr3Json -ExePath $ExePath -Arguments @('service', 'start')
    }
}

function Stop-Bbr3Relay {
    [CmdletBinding(SupportsShouldProcess)]
    param([string]$ExePath)

    if ($PSCmdlet.ShouldProcess('bbr3-edge-relay', 'Stop service')) {
        Invoke-Bbr3Json -ExePath $ExePath -Arguments @('service', 'stop')
    }
}

function Get-Bbr3Metrics {
    [CmdletBinding(DefaultParameterSetName = 'Config')]
    param(
        [string]$ExePath,
        [Parameter(ParameterSetName = 'Config')]
        [string]$Config,
        [Parameter(Mandatory, ParameterSetName = 'Endpoint')]
        [string]$Endpoint
    )

    $command = @('status')
    if ($PSCmdlet.ParameterSetName -eq 'Endpoint') {
        $command += @('--endpoint', $Endpoint)
    } elseif ($Config) {
        $command += @('--config', $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Config))
    }
    Invoke-Bbr3Json -ExePath $ExePath -Arguments $command
}

Export-ModuleMember -Function Get-Bbr3NicCapability, Start-Bbr3Relay, Stop-Bbr3Relay, Get-Bbr3Metrics
