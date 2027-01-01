/**
 * Mesh Master - Web History: the PowerShell side (Windows only).
 *
 * Files on the computer (C:\ProgramData\MeshMaster\webhistory, only SYSTEM and Administrators may access it):
 *   collector.ps1  run every X minutes by the scheduled task "\MeshMaster WebHistory" (as SYSTEM), from the start
 *                  to the end of the chosen period. Reads the new visits from the browser history of every
 *                  Windows user (Chrome, Edge, Firefox; with winsqlite3.dll, part of Windows 10/11) and, when
 *                  chosen, the DNS queries from the Windows log "DNS Client Operational" (switched on for the
 *                  period and put back as it was at the end). Appends one JSON line per visit / per domain to
 *                  history.jsonl. At the end of the period it removes its own task.
 *   config.json    { from, until, interval, dns, dnsPrev }
 *   state.json     { lastRun, lastError, cursors, dnsLast, lastT, sources, finished, dnsOn }
 *   history.jsonl  {"t":"<written>","type":"visit","v":"<visit time>","user":"PC\\ana","br":"chrome","prof":"Default","url":"...","title":"..."}
 *                  {"t":"<written>","type":"dns","d":"example.com","n":12,"from":"...","to":"...","proc":"chrome"}
 *                  "t" is the time the line was written (unique, in order), so new lines are found by "t".
 *   collector.log  errors of the collector itself
 *
 * ctlScript(params) builds the script the plugin runs through the agent (setup / status / results / stop).
 * It prints one line "MMWS <json>" and, for "results", "MMWR <gzip+base64 of history.jsonl lines>".
 *
 * Note: the PowerShell code is inside JS template literals, so it must not contain backticks or "${".
 * PowerShell names ignore case: $P (the parameters of the control script) must never be used for anything else.
 */
"use strict";

const SQLITE_DLL = 'winsqlite3.dll';
const DNS_LOG_SIZE = 50 * 1024 * 1024;

const COMMON = String.raw`
$Utf8 = New-Object System.Text.UTF8Encoding($false)
$NL = [string][char]10
$TaskName = 'MeshMaster WebHistory'
$Collector = Join-Path $Dir 'collector.ps1'
$CfgFile = Join-Path $Dir 'config.json'
$StateFile = Join-Path $Dir 'state.json'
$DataFile = Join-Path $Dir 'history.jsonl'
$LogFile = Join-Path $Dir 'collector.log'
$DnsLog = 'Microsoft-Windows-DNS-Client/Operational'
$DnsLogSize = __DNSSIZE__
$KeepDays = 35
function Iso([DateTime]$d) { return $d.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", [Globalization.CultureInfo]::InvariantCulture) }
function ParseIso($s) {
    if ($s -is [DateTime]) { return $s.ToUniversalTime() }
    return [DateTime]::Parse([string]$s, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
}
# Native programs run with ErrorActionPreference Continue: in Windows PowerShell 5.1 "Stop" turns any
# stderr line of a redirected native command into a terminating error.
function Native($block) { $ErrorActionPreference = 'Continue'; & $block }
function ReadJson([string]$file) { if (Test-Path -LiteralPath $file) { try { return ([IO.File]::ReadAllText($file) | ConvertFrom-Json) } catch { } }; return $null }
function WriteJson([string]$file, $o) { [IO.File]::WriteAllText($file, (ConvertTo-Json -InputObject $o -Depth 6), $Utf8) }
# The collector and the control script never work on the files at the same time
function Lock {
    $script:mutex = New-Object Threading.Mutex($false, 'Global\MeshMasterWebHistory')
    try { if (-not $script:mutex.WaitOne(120000)) { throw 'Prikupljanje upravo traje predugo, pokušajte ponovno za nekoliko minuta.' } } catch [Threading.AbandonedMutexException] { }
}
function Unlock { try { $script:mutex.ReleaseMutex() } catch { } }
function Prop($o, [string]$name, $default) { if (($o -ne $null) -and ($o.PSObject.Properties[$name] -ne $null) -and ($o.$name -ne $null)) { return $o.$name }; return $default }
function SetProp($o, [string]$name, $value) { $o | Add-Member -NotePropertyName $name -NotePropertyValue $value -Force }

# --- our folders: C:\ProgramData lets every user make folders, so a folder an ordinary user made before us (or a
# junction / symbolic link) would let that user change the script the task runs as SYSTEM. Our folders may only
# belong to SYSTEM or Administrators, must not be links, and only SYSTEM and Administrators may access them.
$TrustedSids = @('S-1-5-18', 'S-1-5-32-544')
function OwnerSid([string]$path) { return (Get-Acl -LiteralPath $path).GetOwner([Security.Principal.SecurityIdentifier]).Value }
function IsLink($item) { return (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) }
function Unsafe([string]$path, [string]$why) { return ('Mapa ' + $path + ' ' + $why + ' Iz sigurnosnih razloga ne nastavljam: neka je administrator računala pregleda i obriše, pa pokrenite ponovno.') }
function CheckTree([string]$path) {
    foreach ($c in @(Get-ChildItem -LiteralPath $path -Force)) {
        if (IsLink $c) { throw (Unsafe $path ('sadrži poveznicu ' + $c.Name + '.')) }
        $o = OwnerSid $c.FullName
        if ($TrustedSids -notcontains $o) { throw (Unsafe $path ('sadrži ' + $c.Name + ', a vlasnik nije SYSTEM ni Administratori (' + $o + ').')) }
        if ($c.PSIsContainer) { CheckTree $c.FullName }
    }
}
# $tree: also everything in it
function SecureDir([string]$path, [bool]$tree) {
    $sec = New-Object Security.AccessControl.DirectorySecurity
    $sec.SetAccessRuleProtection($true, $false)
    foreach ($sid in $TrustedSids) {
        $sec.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier($sid)), 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')))
    }
    $item = Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
    if ($item -eq $null) {
        [void][IO.Directory]::CreateDirectory($path, $sec)       # with its rights at once, no moment without them
    } else {
        if (-not $item.PSIsContainer) { throw (Unsafe $path 'nije mapa.') }
        if (IsLink $item) { throw (Unsafe $path 'je poveznica (junction ili simbolička veza).') }
        $o = OwnerSid $path
        if ($TrustedSids -notcontains $o) { throw (Unsafe $path ('nije napravio Mesh Master (vlasnik: ' + $o + ').')) }
        if ($tree) { CheckTree $path }
        Set-Acl -LiteralPath $path -AclObject $sec
    }
    # once more: nothing may have been changed meanwhile
    $item = Get-Item -LiteralPath $path -Force
    if ((IsLink $item) -or ($TrustedSids -notcontains (OwnerSid $path))) { throw (Unsafe $path 'promijenjena je za vrijeme postavljanja.') }
}
# Deletes a folder without ever following a link in it (a link itself is removed, not what it points to)
function SafeDelete([string]$path) {
    $item = Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
    if ($item -eq $null) { return }
    if (IsLink $item) { [IO.Directory]::Delete($path); return }
    foreach ($c in @(Get-ChildItem -LiteralPath $path -Force)) {
        if ($c.PSIsContainer) { if (IsLink $c) { [IO.Directory]::Delete($c.FullName) } else { SafeDelete $c.FullName } }
        else { [IO.File]::Delete($c.FullName) }
    }
    [IO.Directory]::Delete($path)
}

# --- scheduled task: only "\<name>" (root folder) that runs our own script is ours ---
function TaskActionText($t) { return ((@($t.Actions) | ForEach-Object { [string]$_.Execute + ' ' + [string]$_.Arguments }) -join ' | ') }
function IsOurs([string]$text, [string]$script) { return ($text.IndexOf($script, [StringComparison]::OrdinalIgnoreCase) -ge 0) }
# $null = no task with that name in the root folder, else @{ ours; action; task }
function FindTask([string]$name, [string]$script) {
    if (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue) {
        $t = @(Get-ScheduledTask -TaskName $name -TaskPath '\' -ErrorAction SilentlyContinue) | Select-Object -First 1
        if ($t -eq $null) { return $null }
        $a = TaskActionText $t
        return @{ ours = (IsOurs $a $script); action = $a; task = $t }
    }
    $xml = Native { schtasks.exe /Query /TN ('\' + $name) /XML 2>$null }
    if (($LASTEXITCODE -ne 0) -or (-not $xml)) { return $null }
    $x = [xml]((@($xml) | ForEach-Object { [string]$_ }) -join [string][char]10)
    $a = (@($x.Task.Actions.Exec) | ForEach-Object { [string]$_.Command + ' ' + [string]$_.Arguments }) -join ' | '
    return @{ ours = (IsOurs $a $script); action = $a; task = $null }
}
function ForeignMsg([string]$name, $f) { return ('U Task Scheduleru postoji zadatak "' + $name + '" koji nije od Mesh Mastera (pokreće: ' + $f.action + '). Nisam ga dirao.') }
# Deletes the task only if it is ours ($stop: also end its running instance - never from the task itself).
# Returns $null, or a message when another task has the name.
function RemoveTask([string]$name, [string]$script, [bool]$stop) {
    $f = FindTask $name $script
    if ($f -eq $null) { return $null }
    if (-not $f.ours) { return (ForeignMsg $name $f) }
    if ($f.task -ne $null) {
        if ($stop) { try { Stop-ScheduledTask -InputObject $f.task -ErrorAction Stop } catch { } }
        Unregister-ScheduledTask -InputObject $f.task -Confirm:$false -ErrorAction Stop
    } else {
        if ($stop) { Native { schtasks.exe /End /TN ('\' + $name) 2>&1 } | Out-Null }
        Native { schtasks.exe /Delete /TN ('\' + $name) /F 2>&1 } | Out-Null
    }
    return $null
}

# --- the Windows DNS client log: switched on for the period, put back as it was afterwards ---
# @{ enabled; maxSize } of the log now
function DnsLogState {
    $x = Native { wevtutil.exe gl $DnsLog /f:xml 2>&1 }
    if ($LASTEXITCODE -ne 0) { throw ('Ne mogu pročitati postavke DNS zapisnika: ' + (@($x) -join ' ')) }
    $doc = [xml]((@($x) | ForEach-Object { [string]$_ }) -join [string][char]10)
    return @{ enabled = ([string]$doc.channel.enabled -eq 'true'); maxSize = [long]$doc.channel.logging.maxSize }
}
function DnsLogSet([bool]$enabled, [long]$maxSize) {
    $e = 'false'; if ($enabled) { $e = 'true' }
    $r = Native { wevtutil.exe sl $DnsLog ('/e:' + $e) ('/ms:' + $maxSize) 2>&1 }
    if ($LASTEXITCODE -ne 0) {
        # some Windows versions change the size only while the log is off (the events in it stay)
        Native { wevtutil.exe sl $DnsLog '/e:false' 2>&1 } | Out-Null
        $r = Native { wevtutil.exe sl $DnsLog ('/ms:' + $maxSize) 2>&1 }
        $ok = ($LASTEXITCODE -eq 0)
        if ($enabled) { Native { wevtutil.exe sl $DnsLog '/e:true' 2>&1 } | Out-Null }
        if (-not $ok) { throw ('Ne mogu promijeniti postavke DNS zapisnika: ' + (@($r) -join ' ')) }
    }
}
# On, with room for the period; the settings from before are kept in config.json (once)
function DnsOn($cfg) {
    $now = DnsLogState
    if ((Prop $cfg 'dnsPrev' $null) -eq $null) { SetProp $cfg 'dnsPrev' ([pscustomobject]@{ enabled = $now.enabled; maxSize = $now.maxSize }) }
    if ((-not $now.enabled) -or ($now.maxSize -lt $DnsLogSize)) { DnsLogSet $true ([Math]::Max($now.maxSize, [long]$DnsLogSize)) }
}
function DnsRestore($cfg) {
    $prev = Prop $cfg 'dnsPrev' $null
    if ($prev -eq $null) { return }
    # off before: the queries of the period do not stay in the Windows log after it
    if (-not [bool]$prev.enabled) { Native { wevtutil.exe sl $DnsLog '/e:false' 2>&1 } | Out-Null; DnsClear }
    DnsLogSet ([bool]$prev.enabled) ([long]$prev.maxSize)
    SetProp $cfg 'dnsPrev' $null
}
function DnsClear {
    $r = Native { wevtutil.exe cl $DnsLog 2>&1 }
    if ($LASTEXITCODE -ne 0) { throw ('Ne mogu očistiti DNS zapisnik: ' + (@($r) -join ' ')) }
}
`;

// Reads a copy of a browser's history database with the SQLite of Windows (winsqlite3.dll)
const SQLITE = String.raw`
# SQLite of Windows, by its full path (never a winsqlite3.dll from another folder)
$SqliteDll = '__SQLITEDLL__'
if ($SqliteDll -eq 'winsqlite3.dll') { $SqliteDll = Join-Path ([Environment]::SystemDirectory) 'winsqlite3.dll' }
# The databases are in the users' profiles, so a user can put any file there: it is read as a database that is not trusted
# (no functions from its schema, nothing written, pages checked) and only if the tables are real tables (not views).
function LoadSqlite {
    if ('MMWebSqlite' -as [type]) { return }
    if (-not (Test-Path -LiteralPath $SqliteDll)) { throw ('Nema ' + $SqliteDll + ' (Windows 10 ili noviji).') }
    Add-Type -TypeDefinition @"
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
public static class MMWebSqlite {
    const string L = @"$SqliteDll";
    [DllImport(L, CallingConvention = CallingConvention.Winapi)] static extern int sqlite3_open_v2(byte[] file, out IntPtr db, int flags, IntPtr vfs);
    [DllImport(L, CallingConvention = CallingConvention.Winapi)] static extern int sqlite3_close_v2(IntPtr db);
    [DllImport(L, CallingConvention = CallingConvention.Winapi)] static extern int sqlite3_prepare_v2(IntPtr db, byte[] sql, int n, out IntPtr stmt, IntPtr tail);
    [DllImport(L, CallingConvention = CallingConvention.Winapi)] static extern int sqlite3_bind_int64(IntPtr stmt, int i, long v);
    [DllImport(L, CallingConvention = CallingConvention.Winapi)] static extern int sqlite3_step(IntPtr stmt);
    [DllImport(L, CallingConvention = CallingConvention.Winapi)] static extern long sqlite3_column_int64(IntPtr stmt, int i);
    [DllImport(L, CallingConvention = CallingConvention.Winapi)] static extern IntPtr sqlite3_column_text16(IntPtr stmt, int i);
    [DllImport(L, CallingConvention = CallingConvention.Winapi)] static extern int sqlite3_finalize(IntPtr stmt);
    [DllImport(L, CallingConvention = CallingConvention.Winapi)] static extern IntPtr sqlite3_errmsg16(IntPtr db);
    static byte[] Z(string s) { return Encoding.UTF8.GetBytes(s + "\0"); }
    static string Err(IntPtr db) { return "SQLite: " + Marshal.PtrToStringUni(sqlite3_errmsg16(db)); }
    // Runs a statement without parameters, returns the first column of its rows as text
    static List<string> Exec(IntPtr db, string sql) {
        var list = new List<string>();
        IntPtr st;
        if (sqlite3_prepare_v2(db, Z(sql), -1, out st, IntPtr.Zero) != 0) throw new Exception(Err(db));
        try {
            int r;
            while ((r = sqlite3_step(st)) == 100) list.Add(Marshal.PtrToStringUni(sqlite3_column_text16(st, 0)));
            if (r != 101) throw new Exception(Err(db));
        } finally { sqlite3_finalize(st); }
        return list;
    }
    // Rows of (int64, text, text) for a query with one int64 parameter; tables: the ones it reads, which must be real tables
    public static List<object[]> Rows(string file, string sql, long since, string[] tables) {
        var rows = new List<object[]>();
        IntPtr db, st;
        if (sqlite3_open_v2(Z(file), out db, 2, IntPtr.Zero) != 0) { string m = Err(db); sqlite3_close_v2(db); throw new Exception(m); }
        try {
            Exec(db, "PRAGMA trusted_schema = OFF");
            Exec(db, "PRAGMA cell_size_check = ON");
            Exec(db, "PRAGMA query_only = ON");
            foreach (var t in tables) {
                var type = Exec(db, "SELECT type FROM sqlite_master WHERE name = '" + t.Replace("'", "") + "'");
                if ((type.Count != 1) || (type[0] != "table")) throw new Exception("SQLite: " + t + " nije tablica");
            }
            if (sqlite3_prepare_v2(db, Z(sql), -1, out st, IntPtr.Zero) != 0) throw new Exception(Err(db));
            try {
                sqlite3_bind_int64(st, 1, since);
                int r;
                while ((r = sqlite3_step(st)) == 100) rows.Add(new object[] { sqlite3_column_int64(st, 0), Marshal.PtrToStringUni(sqlite3_column_text16(st, 1)), Marshal.PtrToStringUni(sqlite3_column_text16(st, 2)) });
                if (r != 101) throw new Exception(Err(db));
            } finally { sqlite3_finalize(st); }
        } finally { sqlite3_close_v2(db); }
        return rows;
    }
}
"@
}
`;

const COLLECTOR = String.raw`
# Mesh Master - Web History: collects the visited pages (scheduled task "\MeshMaster WebHistory", as SYSTEM)
$ErrorActionPreference = 'Stop'
if (-not $Dir) { $Dir = Split-Path -Parent $MyInvocation.MyCommand.Path }
__COMMON__
__SQLITE__
$MaxRows = 5000
# Chromium: microseconds since 1601; Firefox: microseconds since 1970
$Epoch1601 = 11644473600000000
function FromChromium([long]$v) { return [DateTime]::SpecifyKind((New-Object DateTime(1970, 1, 1)).AddTicks(($v - $Epoch1601) * 10), [DateTimeKind]::Utc) }
function FromFirefox([long]$v) { return [DateTime]::SpecifyKind((New-Object DateTime(1970, 1, 1)).AddTicks($v * 10), [DateTimeKind]::Utc) }
function ToNative([DateTime]$d, [string]$kind) {
    $us = [long](($d.ToUniversalTime() - (New-Object DateTime(1970, 1, 1, 0, 0, 0, [DateTimeKind]::Utc))).Ticks / 10)
    if ($kind -eq 'firefox') { return $us }
    return $us + $Epoch1601
}
$Tables = @{ chromium = [string[]]@('visits', 'urls'); firefox = [string[]]@('moz_historyvisits', 'moz_places') }
$Q = @{
    # without the pages inside frames (3, 4) and reloads (8)
    chromium = 'SELECT v.visit_time, u.url, u.title FROM visits v JOIN urls u ON u.id = v.url WHERE v.visit_time > ?1 AND (v.transition & 255) NOT IN (3, 4, 8) ORDER BY v.visit_time LIMIT ' + $MaxRows
    # without embedded pages (4), frames (8) and reloads (9)
    firefox = 'SELECT v.visit_date, p.url, p.title FROM moz_historyvisits v JOIN moz_places p ON p.id = v.place_id WHERE v.visit_date > ?1 AND v.visit_type NOT IN (4, 8, 9) ORDER BY v.visit_date LIMIT ' + $MaxRows
}

# the message itself, not PowerShell's "Exception calling ... with ... argument(s)" around it
function ErrText($e) { $x = $e.Exception; while ($x.InnerException -ne $null) { $x = $x.InnerException }; return $x.Message }
function Log($m) { try { [IO.File]::AppendAllText($LogFile, (Iso ([DateTime]::UtcNow)) + ' ' + $m + $NL, $Utf8) } catch { } }
function Under([string]$base, [string[]]$parts) { $x = $base; foreach ($s in $parts) { $x = Join-Path $x $s }; return $x }

# Windows user profiles (not the system ones): @{ path; user }
function Profiles {
    $list = @()
    foreach ($u in @(Get-CimInstance Win32_UserProfile -ErrorAction Stop | Where-Object { (-not $_.Special) -and $_.LocalPath })) {
        $name = $null
        try { $name = (New-Object Security.Principal.SecurityIdentifier($u.SID)).Translate([Security.Principal.NTAccount]).Value } catch { $name = Split-Path -Leaf $u.LocalPath }
        $list += @{ path = [string]$u.LocalPath; user = [string]$name }
    }
    return $list
}

# History databases of one Windows user: @{ key; br; prof; file; kind }
function Sources($pr) {
    $list = @()
    foreach ($b in @(@('chrome', @('AppData', 'Local', 'Google', 'Chrome', 'User Data')), @('edge', @('AppData', 'Local', 'Microsoft', 'Edge', 'User Data')))) {
        $root = Under $pr.path $b[1]
        if (-not (Test-Path -LiteralPath $root)) { continue }
        foreach ($d in @(Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue | Where-Object { ($_.Name -eq 'Default') -or ($_.Name -like 'Profile *') })) {
            $f = Join-Path $d.FullName 'History'
            if (Test-Path -LiteralPath $f) { $list += @{ key = $b[0] + '|' + $f; br = $b[0]; prof = $d.Name; file = $f; kind = 'chromium' } }
        }
    }
    $ff = Under $pr.path @('AppData', 'Roaming', 'Mozilla', 'Firefox', 'Profiles')
    if (Test-Path -LiteralPath $ff) {
        foreach ($d in @(Get-ChildItem -LiteralPath $ff -Directory -ErrorAction SilentlyContinue)) {
            $f = Join-Path $d.FullName 'places.sqlite'
            if (Test-Path -LiteralPath $f) { $list += @{ key = 'firefox|' + $f; br = 'firefox'; prof = $d.Name; file = $f; kind = 'firefox' } }
        }
    }
    return $list
}

# The browser keeps its database open: copied (with its journal) and read from the copy
function CopyDb([string]$src, [string]$dst) {
    foreach ($ext in @('', '-wal', '-journal')) {
        Remove-Item -LiteralPath ($dst + $ext) -Force -ErrorAction SilentlyContinue
        if (-not (Test-Path -LiteralPath ($src + $ext))) { continue }
        $in = [IO.File]::Open($src + $ext, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
        try { $o = [IO.File]::Create($dst + $ext); try { $in.CopyTo($o) } finally { $o.Close() } } finally { $in.Close() }
    }
}
function DropCopy([string]$dst) { foreach ($ext in @('', '-wal', '-journal', '-shm')) { Remove-Item -LiteralPath ($dst + $ext) -Force -ErrorAction SilentlyContinue } }

function Cut([string]$s, [int]$n) { if ($s -eq $null) { return '' }; if ($s.Length -gt $n) { return $s.Substring(0, $n) }; return $s }
# Lines of history.jsonl: "t" unique and after the last one written
function NextT {
    $t = [DateTime]::UtcNow
    $t = $t.AddTicks(-($t.Ticks % 10000))     # whole milliseconds, as written
    if ($script:lastT -and ($t -le $script:lastT)) { $t = $script:lastT.AddMilliseconds(1) }
    $script:lastT = $t
    return (Iso $t)
}
function AddRow($row) { [void]$script:rows.Add((ConvertTo-Json -InputObject $row -Compress)) }

# New visits of one database, after its cursor and within the period
function Visits($src, $pr, $state, [DateTime]$from, [DateTime]$until) {
    $cur = [long](ToNative $from $src.kind)
    $c = Prop $state.cursors $src.key $null
    if (($c -ne $null) -and ([long]$c -gt $cur)) { $cur = [long]$c }
    $end = [long](ToNative $until $src.kind)
    $tmp = Join-Path $Dir 'copy.sqlite'
    CopyDb $src.file $tmp
    $n = 0
    try {
        for ($round = 0; $round -lt 20; $round++) {
            $list = [MMWebSqlite]::Rows($tmp, $Q[$src.kind], $cur, $Tables[$src.kind])
            foreach ($r in $list) {
                $v = [long]$r[0]
                if ($v -gt $cur) { $cur = $v }
                if ($v -gt $end) { continue }
                $url = [string]$r[1]
                if ($url -notmatch '^(https?|ftp)://') { continue }
                if ($src.kind -eq 'firefox') { $at = FromFirefox $v } else { $at = FromChromium $v }
                AddRow ([ordered]@{ t = (NextT); type = 'visit'; v = (Iso $at); user = $pr.user; br = $src.br; prof = $src.prof; url = (Cut $url 2000); title = (Cut ([string]$r[2]) 300) })
                $n++
            }
            if ($list.Count -lt $MaxRows) { break }
        }
    } finally { DropCopy $tmp }
    SetProp $state.cursors $src.key $cur
    return $n
}

# DNS queries answered since the last run, one line per domain and program
function DnsEvents([long]$after) {
    $xp = '*[System[(EventID=3008) and (EventRecordID>' + $after + ')]]'
    return @(Get-WinEvent -LogName $DnsLog -FilterXPath $xp -Oldest -ErrorAction SilentlyContinue)
}
function DnsMaxRecord {
    $e = @(Get-WinEvent -LogName $DnsLog -MaxEvents 1 -ErrorAction SilentlyContinue)
    if ($e.Count -eq 0) { return [long]0 }
    return [long]$e[0].RecordId
}
function ProcName([int]$id) {
    if (-not $script:procs.ContainsKey($id)) {
        $n = ''
        try { $n = (Get-Process -Id $id -ErrorAction Stop).ProcessName } catch { }
        $script:procs[$id] = $n
    }
    return $script:procs[$id]
}
function Dns($state, [DateTime]$from, [DateTime]$until) {
    $last = [long](Prop $state 'dnsLast' 0)
    $max = DnsMaxRecord
    if ($max -lt $last) { $last = 0 }     # the log was cleared
    $agg = [ordered]@{}
    $script:procs = @{}
    $after = $last
    foreach ($e in (DnsEvents $after)) {
        if ([long]$e.RecordId -le $after) { continue }
        if ([long]$e.RecordId -gt $last) { $last = [long]$e.RecordId }
        $at = $e.TimeCreated.ToUniversalTime()
        if (($at -lt $from) -or ($at -gt $until)) { continue }
        $pv = @($e.Properties | ForEach-Object { $_.Value })
        if ($pv.Count -lt 4) { continue }
        # QueryName, QueryType, QueryOptions, QueryStatus: answered A, AAAA and HTTPS queries
        if (([int]$pv[3] -ne 0) -or (@(1, 28, 65) -notcontains [int]$pv[1])) { continue }
        $d = ([string]$pv[0]).Trim().TrimEnd('.').ToLowerInvariant()
        if (($d.IndexOf('.') -lt 0) -or ($d -match '\.(in-addr|ip6)\.arpa$|\.local$|^wpad\.|^localhost')) { continue }
        $proc = ProcName ([int]$e.ProcessId)
        $k = $d + '|' + $proc
        if ($agg.Contains($k)) { $a = $agg[$k]; $a.n++; if ($at -gt $a.to) { $a.to = $at } }
        else { $agg[$k] = @{ d = $d; proc = $proc; n = 1; from = $at; to = $at } }
    }
    foreach ($a in $agg.Values) { AddRow ([ordered]@{ t = (NextT); type = 'dns'; d = $a.d; n = $a.n; from = (Iso $a.from); to = (Iso $a.to); proc = $a.proc }) }
    SetProp $state 'dnsLast' $last
    return $agg.Count
}

# Lines older than $KeepDays days are dropped (the server keeps what it has copied)
function Prune {
    if (-not (Test-Path -LiteralPath $DataFile)) { return }
    $limit = Iso ([DateTime]::UtcNow.AddDays(-$KeepDays))
    $first = $null
    foreach ($l in [IO.File]::ReadLines($DataFile)) { $first = $l; break }
    if (($first -eq $null) -or ($first.Length -lt 30) -or ([string]::CompareOrdinal($first.Substring(6, 24), $limit) -ge 0)) { return }
    $keep = @([IO.File]::ReadAllLines($DataFile) | Where-Object { ($_.Length -ge 30) -and ([string]::CompareOrdinal($_.Substring(6, 24), $limit) -ge 0) })
    [IO.File]::WriteAllText($DataFile, (($keep -join $NL) + $(if ($keep.Count) { $NL } else { '' })), $Utf8)
}

function Main {
    $cfg = ReadJson $CfgFile
    if ($cfg -eq $null) { return }
    $state = ReadJson $StateFile
    if ($state -eq $null) { $state = [pscustomobject]@{} }
    if ((Prop $state 'cursors' $null) -eq $null) { SetProp $state 'cursors' ([pscustomobject]@{}) }
    if (Prop $state 'lastT' $null) { $script:lastT = ParseIso $state.lastT; $script:lastT = $script:lastT.AddTicks(-($script:lastT.Ticks % 10000)) } else { $script:lastT = $null }
    $script:rows = New-Object System.Collections.ArrayList
    $now = [DateTime]::UtcNow
    $from = ParseIso $cfg.from
    $until = ParseIso $cfg.until
    if ($now -lt $from) { return }        # the period has not started yet
    $errors = @()
    $sources = @()
    try {
        LoadSqlite
        foreach ($pr in @(Profiles)) {
            foreach ($src in @(Sources $pr)) {
                try { $n = Visits $src $pr $state $from $until; $sources += [ordered]@{ user = $pr.user; br = $src.br; prof = $src.prof; n = $n } }
                catch { $errors += ($src.br + ' (' + $pr.user + ', ' + $src.prof + '): ' + (ErrText $_)) }
            }
        }
    } catch { $errors += ('Povijest preglednika: ' + $_.Exception.Message) }
    $dnsOn = $false
    if ([bool](Prop $cfg 'dns' $false)) {
        try {
            if ((Prop $state 'dnsLast' $null) -eq $null) { DnsOn $cfg; WriteJson $CfgFile $cfg; SetProp $state 'dnsLast' (DnsMaxRecord) }
            else { [void](Dns $state $from $until) }
            $dnsOn = $true
        } catch { $errors += ('DNS: ' + $_.Exception.Message) }
    }
    if ($script:rows.Count -gt 0) { [IO.File]::AppendAllText($DataFile, (($script:rows.ToArray()) -join $NL) + $NL, $Utf8) }
    if ($script:lastT) { SetProp $state 'lastT' (Iso $script:lastT) }
    SetProp $state 'lastRun' (Iso $now)
    SetProp $state 'lastRows' $script:rows.Count
    SetProp $state 'sources' @($sources)
    SetProp $state 'dnsOn' $dnsOn
    if ($errors.Count -gt 0) { SetProp $state 'lastError' ($errors -join ' | '); SetProp $state 'lastErrorT' (Iso $now) } else { SetProp $state 'lastError' $null }
    # the end of the period: the DNS log as it was before, and no more runs
    if ($now -ge $until) {
        try { DnsRestore $cfg; WriteJson $CfgFile $cfg } catch { SetProp $state 'lastError' ('DNS zapisnik nije vraćen: ' + $_.Exception.Message) }
        SetProp $state 'finished' (Iso $now)
        WriteJson $StateFile $state
        $m = RemoveTask $TaskName $Collector $false
        if ($m) { Log $m }
    } else { WriteJson $StateFile $state }
    Prune
}

if (-not $MMWEB_NOMAIN) {
    Lock
    try { Main } catch { Log ([string]$_) } finally { Unlock }
}
`.split('__COMMON__').join(COMMON).split('__SQLITE__').join(SQLITE);

const CTL = String.raw`
$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }
$P = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__PARAMS__')) | ConvertFrom-Json
if (-not $Dir) { $Dir = Join-Path $env:ProgramData 'MeshMaster\webhistory' }
__COMMON__
__SQLITE__
$out = [ordered]@{ ok = $true; warnings = @() }
function Emit { Write-Output ('MMWS ' + (ConvertTo-Json -InputObject $out -Compress -Depth 6)) }
# a time from the parameters as the text it was (PowerShell 7 turns such JSON strings into dates, 5.1 does not)
function Str($v) { if ($v -is [DateTime]) { return (Iso $v) }; if ($v -eq $null) { return '' }; return [string]$v }

function RegisterTask([DateTime]$untilUtc, [int]$minutes) {
    $f = FindTask $TaskName $Collector
    if (($f -ne $null) -and (-not $f.ours)) { throw (ForeignMsg $TaskName $f) }
    $ps = Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $arg = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + $Collector + '"'
    try {
        $dur = $untilUtc - [DateTime]::UtcNow + (New-TimeSpan -Days 1)
        $trigger = New-ScheduledTaskTrigger -Once -At ((Get-Date).AddMinutes(1)) -RepetitionInterval (New-TimeSpan -Minutes $minutes) -RepetitionDuration $dur
        $action = New-ScheduledTaskAction -Execute $ps -Argument $arg
        $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 30)
        Register-ScheduledTask -TaskName $TaskName -TaskPath '\' -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'Mesh Master: posjećene web stranice (MeshCentral plugin)' -Force | Out-Null
    } catch {
        $e1 = [string]$_
        # older Windows without the ScheduledTasks module (the paths have no spaces, so no quotes are needed)
        $tr = $ps + ' -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File ' + $Collector
        $r = Native { schtasks.exe /Create /TN ('\' + $TaskName) /SC MINUTE /MO $minutes /RU SYSTEM /RL HIGHEST /F /TR $tr 2>&1 }
        if ($LASTEXITCODE -ne 0) { throw ('Ne mogu napraviti zakazani zadatak: ' + $e1 + ' / ' + ($r -join ' ')) }
    }
}
function RunTaskNow {
    try { Start-ScheduledTask -TaskName $TaskName -TaskPath '\' -ErrorAction Stop }
    catch { Native { schtasks.exe /Run /TN ('\' + $TaskName) 2>&1 } | Out-Null }
}

function TaskInfo {
    $o = [ordered]@{ exists = $false }
    $f = $null
    try { $f = FindTask $TaskName $Collector } catch { }
    if ($f -eq $null) { return $o }
    $o.exists = $true
    $o.ours = [bool]$f.ours
    if (-not $f.ours) { $o.foreign = $f.action; return $o }
    if ($f.task -ne $null) {
        $o.state = [string]$f.task.State
        try {
            $i = Get-ScheduledTaskInfo -InputObject $f.task -ErrorAction Stop
            if ($i.LastRunTime -and $i.LastRunTime.Year -gt 2000) { $o.lastRun = Iso $i.LastRunTime }
            if ($i.NextRunTime -and $i.NextRunTime.Year -gt 2000) { $o.nextRun = Iso $i.NextRunTime }
            $o.lastResult = $i.LastTaskResult
        } catch { }
    }
    return $o
}

function Status {
    $out.task = TaskInfo
    $out.config = ReadJson $CfgFile
    $out.state = ReadJson $StateFile
    $out.count = 0
    $out.bytes = 0
    if (Test-Path -LiteralPath $DataFile) {
        $n = 0
        foreach ($l in [IO.File]::ReadLines($DataFile)) { if ($l.StartsWith('{')) { $n++ } }
        $out.count = $n
        $out.bytes = (Get-Item -LiteralPath $DataFile).Length
    }
    $out.now = Iso ([DateTime]::UtcNow)
}

# Lines of history.jsonl written after $since (in order of "t"), at most $max of them
function NewLines([string]$since, [int]$max) {
    $lines = New-Object System.Collections.ArrayList
    $more = $false
    if (Test-Path -LiteralPath $DataFile) {
        foreach ($l in [IO.File]::ReadLines($DataFile)) {
            if (-not $l.StartsWith('{"t":"') -or $l.Length -lt 30) { continue }
            if ($since -and ([string]::CompareOrdinal($l.Substring(6, 24), $since) -le 0)) { continue }
            if ($lines.Count -ge $max) { $more = $true; break }
            [void]$lines.Add($l)
        }
    }
    return @{ lines = $lines; more = $more }
}
function Gz([string]$s) {
    $ms = New-Object IO.MemoryStream
    $gz = New-Object IO.Compression.GZipStream($ms, [IO.Compression.CompressionMode]::Compress)
    $b = $Utf8.GetBytes($s)
    $gz.Write($b, 0, $b.Length)
    $gz.Close()
    return [Convert]::ToBase64String($ms.ToArray())
}

try {
    if ($PSVersionTable.PSVersion.Major -lt 3) { throw 'Potreban je PowerShell 3.0 ili noviji.' }
    switch ([string]$P.action) {
        'setup' {
            # The collector runs as SYSTEM and the history is private: only SYSTEM and Administrators may access these files
            SecureDir (Split-Path -Parent $Dir) $false
            SecureDir $Dir $true
            # what this Windows can do, before anything is changed
            try { LoadSqlite; [void][MMWebSqlite]::Rows(':memory:', 'SELECT ?1, sqlite_version(), 1', 0, [string[]]@()) } catch { $out.warnings += ('Povijest preglednika se ne može čitati (winsqlite3.dll, Windows 10 ili noviji): ' + $_.Exception.Message) }
            if ([bool]$P.dns) { try { [void](DnsLogState) } catch { $out.warnings += ('DNS zapis nije dostupan: ' + $_.Exception.Message) } }
            Lock
            try {
                $f = FindTask $TaskName $Collector
                if (($f -ne $null) -and (-not $f.ours)) { throw (ForeignMsg $TaskName $f) }
                $bom = New-Object System.Text.UTF8Encoding($true)
                [IO.File]::WriteAllText($Collector, [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__COLLECTOR__')), $bom)
                $cfg = ReadJson $CfgFile
                if ($cfg -eq $null) { $cfg = [pscustomobject]@{} }
                SetProp $cfg 'from' (Str $P.from)
                SetProp $cfg 'until' (Str $P.until)
                SetProp $cfg 'interval' ([int]$P.interval)
                $wasDns = [bool](Prop $cfg 'dns' $false)
                SetProp $cfg 'dns' ([bool]$P.dns)
                $state = ReadJson $StateFile
                if ($state -ne $null) {
                    SetProp $state 'finished' $null
                    # DNS for this period, and the log was put back at the end of an earlier one: switched on again
                    if ([bool]$P.dns -and ((Prop $cfg 'dnsPrev' $null) -eq $null)) { SetProp $state 'dnsLast' $null }
                    # DNS switched off for the new period: the log as it was
                    if ($wasDns -and (-not [bool]$P.dns)) { try { DnsRestore $cfg } catch { $out.warnings += [string]$_ }; SetProp $state 'dnsLast' $null }
                    WriteJson $StateFile $state
                }
                WriteJson $CfgFile $cfg
                RegisterTask (ParseIso $P.until) ([int]$P.interval)
            } finally { Unlock }
            # the first run now (it only switches the DNS log on and starts counting from the beginning of the period)
            RunTaskNow
            Status
        }
        'status' { Status }
        'results' {
            Lock
            try { $resL = NewLines (Str $P.since) ([int]$P.max) } finally { Unlock }
            $out.rows = $resL.lines.Count
            $out.more = $resL.more
            Status
            Emit
            if ($resL.lines.Count -gt 0) { Write-Output ('MMWR ' + (Gz (($resL.lines.ToArray()) -join [string][char]10))) }
            exit 0
        }
        'stop' {
            if (Test-Path -LiteralPath $Dir) {
                Lock
                try {
                    $m = RemoveTask $TaskName $Collector $true
                    if ($m) { $out.warnings += $m }
                    $cfg = ReadJson $CfgFile
                    if ($cfg -ne $null) {
                        try { DnsRestore $cfg } catch { $out.warnings += ('DNS zapisnik nije vraćen: ' + $_.Exception.Message) }
                        SetProp $cfg 'until' (Iso ([DateTime]::UtcNow))
                        WriteJson $CfgFile $cfg
                    }
                    $state = ReadJson $StateFile
                    if ($state -ne $null) { SetProp $state 'finished' (Iso ([DateTime]::UtcNow)); WriteJson $StateFile $state }
                    if ($P.deleteData) {
                        # after the end of monitoring nothing stays on the computer, but only once the server has copied everything
                        $copied = Prop $P 'copiedUntil' $null
                        if (($copied -ne $null) -and ((NewLines (Str $copied) 1).lines.Count -gt 0)) { $out.notCopied = $true }
                        else { $out.deleted = $true }
                    }
                } finally { Unlock }
                if ($out.deleted) {
                    Start-Sleep -Seconds 1
                    SafeDelete $Dir
                    $parent = Split-Path -Parent $Dir
                    if ((Test-Path -LiteralPath $parent) -and -not (Get-ChildItem -LiteralPath $parent -Force)) { [IO.Directory]::Delete($parent) }
                }
            }
            Status
        }
        default { throw ('Nepoznata akcija ' + $P.action) }
    }
} catch {
    $out.ok = $false
    $out.error = [string]$_
}
Emit
`.split('__COMMON__').join(COMMON).split('__SQLITE__').join(SQLITE);

function fill(s, dll) {
    return s.split('__SQLITEDLL__').join(dll || SQLITE_DLL).split('__DNSSIZE__').join(String(DNS_LOG_SIZE));
}

// The collector as it is written on the computer (dll: only for the tests, e.g. libsqlite3.so.0)
function collectorScript(dll) { return fill(COLLECTOR, dll); }

function ctlScript(params, dll) {
    const b64 = Buffer.from(JSON.stringify(params), 'utf8').toString('base64');
    let s = fill(CTL, dll).split('__PARAMS__').join(b64);
    s = s.split('__COLLECTOR__').join(params.action === 'setup' ? Buffer.from(collectorScript(dll), 'utf8').toString('base64') : '');
    return s;
}

module.exports = { ctlScript, collectorScript, SQLITE_DLL };
