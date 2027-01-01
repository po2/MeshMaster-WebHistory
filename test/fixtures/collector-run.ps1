# Runs the collector (lib/agent.js) in pwsh on Linux, with the Windows-only parts (profiles, DNS log, task) replaced. Used by test/collector.test.js
param([string]$Root, [string]$Mode)
$Dir = Join-Path $Root 'data'
$MMWEB_NOMAIN = $true
. (Join-Path $Root 'collector.ps1')
$script:calls = @()
function Profiles { return @(Get-ChildItem -LiteralPath (Join-Path $Root 'prof') -Directory | Sort-Object Name | ForEach-Object { @{ path = $_.FullName; user = 'PC\' + $_.Name } }) }
function DnsLogState { return @{ enabled = $false; maxSize = 1052672 } }
function DnsLogSet([bool]$e, [long]$s) { $script:calls += ('set ' + $e + ' ' + $s) }
function DnsClear { $script:calls += 'clear' }
function Native($block) { }
function DnsMaxRecord { return [long]100 }
function Ev($id, $name, $type, $status, $procId, $ago) { return [pscustomobject]@{ RecordId = $id; TimeCreated = [DateTime]::Now.AddSeconds(-$ago); ProcessId = $procId; Properties = @(@($name, $type, '', $status) | ForEach-Object { [pscustomobject]@{ Value = $_ } }) } }
function DnsEvents([long]$after) {
    $script:calls += ('events>' + $after)
    return @((Ev 101 'www.index.hr.' 1 0 $PID 50), (Ev 102 'www.index.hr' 28 0 $PID 40), (Ev 103 'nxdomain.example' 1 9003 $PID 30), (Ev 104 '4.3.2.1.in-addr.arpa' 12 0 $PID 20), (Ev 105 'printer' 1 0 $PID 10), (Ev 106 'github.com' 65 0 $PID 5), (Ev 99 'old.example.com' 1 0 $PID 5))
}
function RemoveTask($n, $s, $stop) { $script:calls += 'removeTask'; return $null }
if ($Mode -eq 'cfg') {
    New-Item -ItemType Directory -Force $Dir | Out-Null
    WriteJson $CfgFile ([pscustomobject]@{ from = (Iso ([DateTime]::UtcNow.AddHours(-1))); until = (Iso ([DateTime]::UtcNow.AddHours(1))); interval = 15; dns = $true })
}
if ($Mode -eq 'end') { $c = ReadJson $CfgFile; SetProp $c 'until' (Iso ([DateTime]::UtcNow.AddSeconds(-1))); WriteJson $CfgFile $c }
Lock; try { Main } finally { Unlock }
Write-Output ('CALLS ' + ($script:calls -join ', '))
