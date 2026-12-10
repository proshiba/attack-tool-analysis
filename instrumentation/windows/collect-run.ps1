<#
.SYNOPSIS
  Standardized telemetry collection for one verification run window (.21 lab).

.DESCRIPTION
  Exports the detection-relevant Windows channels, time-filtered to [StartUtc, EndUtc],
  as EVTX (for the audit harness / evtx-sigma-checker) plus a combined events.json
  (for quick inspection and sanitized evidence extraction). Lives at C:\Tools\collect-run.ps1
  on win_verify_baseline. See playbooks/prepare-windows-target.md step 5 and verify-tool.md step 4.

  Channels:
    - Microsoft-Windows-Sysmon/Operational          (the five dimensions)
    - Security                                       (4688 cmdline, 4663 handle, 4672/4673 priv, logon)
    - Microsoft-Windows-PowerShell/Operational       (4104 script block, 4103 module)
    - Microsoft-Windows-Windows Defender/Operational (1116/1117 detections, if Defender on)

.PARAMETER StartUtc
  ISO-8601 UTC start of the run window, e.g. 2026-12-10T05:00:00Z.

.PARAMETER EndUtc
  ISO-8601 UTC end of the run window.

.PARAMETER OutDir
  Output directory (created if absent). EVTX files + events.json are written here.

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File C:\Tools\collect-run.ps1 `
    -StartUtc 2026-12-10T05:00:00Z -EndUtc 2026-12-10T05:20:00Z -OutDir C:\lab\runs\clickfix-1
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)] [string] $StartUtc,
  [Parameter(Mandatory = $true)] [string] $EndUtc,
  [Parameter(Mandatory = $true)] [string] $OutDir
)

$ErrorActionPreference = 'Stop'

function To-Utc([string]$s) {
  # Parse as UTC regardless of local tz; accept trailing Z or offset.
  return [datetimeoffset]::Parse($s, [cultureinfo]::InvariantCulture,
    [System.Globalization.DateTimeStyles]::AssumeUniversal -bor
    [System.Globalization.DateTimeStyles]::AdjustToUniversal).UtcDateTime
}

$start = To-Utc $StartUtc
$end   = To-Utc $EndUtc
if ($end -le $start) { throw "EndUtc ($EndUtc) must be after StartUtc ($StartUtc)" }

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

# Channel name -> output basename
$channels = [ordered]@{
  'Microsoft-Windows-Sysmon/Operational'          = 'sysmon'
  'Security'                                      = 'security'
  'Microsoft-Windows-PowerShell/Operational'      = 'powershell'
  'Microsoft-Windows-Windows Defender/Operational'= 'defender'
}

# Build a time-range XPath query. EVT @SystemTime is ALWAYS UTC (ISO 8601), so an absolute
# UTC range is timezone-unambiguous — unlike Get-WinEvent -FilterHashtable, whose StartTime/
# EndTime are interpreted in LOCAL time (a frequent off-by-tz-offset bug on non-UTC hosts).
$nowUtc    = (Get-Date).ToUniversalTime()
$startIso  = $start.ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
$endIso    = $end.ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
$xpath     = "*[System[TimeCreated[@SystemTime>='$startIso' and @SystemTime<='$endIso']]]"

$combined = New-Object System.Collections.ArrayList
$manifest = [ordered]@{
  collected_at_utc = $nowUtc.ToString('o')
  window           = @{ start_utc = $start.ToString('o'); end_utc = $end.ToString('o') }
  host             = $env:COMPUTERNAME
  channels         = [ordered]@{}
}

foreach ($chan in $channels.Keys) {
  $base = $channels[$chan]
  $evtxPath = Join-Path $OutDir "$base.evtx"
  $count = 0
  try {
    # Export time-filtered EVTX (overwrite).
    & wevtutil epl "$chan" "$evtxPath" "/q:$xpath" /ow:true 2>$null
  } catch {
    Write-Warning "EVTX export failed for '$chan': $($_.Exception.Message)"
  }

  # Also pull structured records into the combined json.
  try {
    # FilterHashtable StartTime/EndTime are compared in LOCAL time; convert the UTC window.
    $events = Get-WinEvent -FilterHashtable @{ LogName = $chan; StartTime = $start.ToLocalTime(); EndTime = $end.ToLocalTime() } -ErrorAction Stop
    foreach ($e in $events) {
      $count++
      [void]$combined.Add([ordered]@{
        channel      = $chan
        time_created = $e.TimeCreated.ToUniversalTime().ToString('o')
        event_id     = $e.Id
        provider     = $e.ProviderName
        level        = $e.LevelDisplayName
        record_id    = $e.RecordId
        message      = $e.Message
      })
    }
  } catch [Exception] {
    # "No events were found" is normal for a quiet channel (e.g. Defender off).
    if ($_.Exception.Message -notmatch 'No events were found') {
      Write-Warning "Get-WinEvent failed for '$chan': $($_.Exception.Message)"
    }
  }
  $manifest.channels[$base] = @{ channel = $chan; evtx = (Test-Path $evtxPath); events = $count }
  Write-Host ("  {0,-12} {1,6} events -> {2}" -f $base, $count, $evtxPath)
}

# Combined json (sorted by time) + manifest.
$combined | Sort-Object { $_.time_created } |
  ConvertTo-Json -Depth 6 | Out-File -Encoding utf8 (Join-Path $OutDir 'events.json')
$manifest | ConvertTo-Json -Depth 6 | Out-File -Encoding utf8 (Join-Path $OutDir 'collect-manifest.json')

Write-Host "collect-run: wrote $($combined.Count) total events to $OutDir"
