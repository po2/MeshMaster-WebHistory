"use strict";
// The PowerShell of the computers, run in pwsh (Linux) against real SQLite databases with the schema of the
// browsers. Skipped where pwsh, python3 or libsqlite3 is missing. The Windows-only parts (user profiles, the DNS
// log, the scheduled task) are replaced in test/fixtures/collector-run.ps1.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs'), os = require('os'), path = require('path'), cp = require('child_process');
const agent = require('../lib/agent.js');

function has(cmd, args) { try { cp.execFileSync(cmd, args, { stdio: 'ignore' }); return true; } catch (ex) { return false; } }
const SQLITE = ['/usr/lib/x86_64-linux-gnu/libsqlite3.so.0', '/usr/lib/aarch64-linux-gnu/libsqlite3.so.0', '/usr/lib64/libsqlite3.so.0'].find((f) => fs.existsSync(f));
const skip = !(has('pwsh', ['-NoProfile', '-Command', 'exit 0']) && has('python3', ['-c', 'import sqlite3']) && SQLITE) && 'needs pwsh, python3 and libsqlite3';
const FIX = path.join(__dirname, 'fixtures');

function lines(file) { return fs.readFileSync(file, 'utf8').split('\n').filter((l) => l).map((l) => JSON.parse(l)); }
function pwsh(file, args) { return cp.execFileSync('pwsh', ['-NoProfile', '-File', file].concat(args), { encoding: 'utf8', timeout: 120000 }); }

test('collector: new visits of Chrome, Edge and Firefox, DNS queries, the end of the period', { skip }, () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'mmweb-col-'));
    fs.mkdirSync(path.join(root, 'data'));
    fs.writeFileSync(path.join(root, 'collector.ps1'), agent.collectorScript(SQLITE));
    const run = path.join(root, 'run.ps1');
    fs.copyFileSync(path.join(FIX, 'collector-run.ps1'), run);
    cp.execFileSync('python3', [path.join(FIX, 'mkdb.py'), path.join(root, 'prof'), '1']);

    // 1st run: the DNS log is switched on (as it was before: kept), no rows yet from DNS
    let out = pwsh(run, ['-Root', root, '-Mode', 'cfg']);
    assert.match(out, /CALLS set True 52428800/);
    const data = path.join(root, 'data', 'history.jsonl');
    let rows = lines(data);
    const visits = rows.filter((r) => r.type === 'visit');
    assert.deepStrictEqual(visits.map((r) => r.br + ' ' + r.url), [
        'chrome https://www.index.hr/vijesti', 'chrome https://github.com/po2', 'edge https://portal.office.com/', 'firefox https://www.njuskalo.hr/'
    ], 'before the period, frames, chrome:// pages and reloads left out; Firefox read with its -wal file');
    assert.strictEqual(visits[0].title, 'Index.hr – vijesti');
    assert.strictEqual(visits[0].user, 'PC\\ana');
    assert.strictEqual(visits[2].prof, 'Profile 1');
    const cfg = JSON.parse(fs.readFileSync(path.join(root, 'data', 'config.json'), 'utf8'));
    assert.deepStrictEqual(cfg.dnsPrev, { enabled: false, maxSize: 1052672 });

    // a user puts a database made to attack the reader in their profile: not read
    cp.execFileSync('python3', [path.join(FIX, 'mkdb.py'), path.join(root, 'prof'), '3']);
    // 2nd run: nothing new from the browsers, the DNS queries (answered A/AAAA/HTTPS, one line per domain and program)
    out = pwsh(run, ['-Root', root, '-Mode', 'x']);
    assert.match(out, /events>100/);
    rows = lines(data);
    assert.strictEqual(rows.filter((r) => r.type === 'visit').length, 4, 'the same visits are not read twice');
    assert.ok(!rows.some((r) => r.user === 'PC\\eve'), 'nothing from the database whose "visits" is a view');
    assert.match(JSON.parse(fs.readFileSync(path.join(root, 'data', 'state.json'), 'utf8')).lastError, /chrome \(PC\\eve, Default\): SQLite: visits nije tablica/);
    fs.rmSync(path.join(root, 'prof', 'eve'), { recursive: true });
    const dns = rows.filter((r) => r.type === 'dns');
    assert.deepStrictEqual(dns.map((r) => r.d + ' ' + r.n), ['www.index.hr 2', 'github.com 1'], 'failed queries, reverse lookups, names without a dot and older records left out');
    // "t" is unique and in order: the server copies the lines after the last "t" it has
    const ts = rows.map((r) => r.t);
    assert.deepStrictEqual(ts.slice().sort(), ts);
    assert.strictEqual(new Set(ts).size, ts.length);

    // a new visit, then the end of the period: the DNS log as it was, the task removed
    cp.execFileSync('python3', [path.join(FIX, 'mkdb.py'), path.join(root, 'prof'), '2']);
    out = pwsh(run, ['-Root', root, '-Mode', 'end']);
    assert.match(out, /clear, set False 1052672/, 'off before: the log is cleared, then as it was');
    assert.match(out, /removeTask/);
    rows = lines(data);
    assert.strictEqual(rows.filter((r) => r.type === 'visit').pop().url, 'https://www.hnb.hr/');
    const st = JSON.parse(fs.readFileSync(path.join(root, 'data', 'state.json'), 'utf8'));
    assert.ok(st.finished);
    assert.strictEqual(st.lastError, null);
    assert.strictEqual(JSON.parse(fs.readFileSync(path.join(root, 'data', 'config.json'), 'utf8')).dnsPrev, null);
});

test('control script: results after "since", gzip, at most "max" lines', { skip }, () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'mmweb-ctl-'));
    const rows = [1, 2, 3].map((i) => JSON.stringify({ t: '2027-01-01T10:00:0' + i + '.000Z', type: 'visit', v: '2027-01-01T09:00:00.000Z', url: 'https://a' + i + '.hr/', title: 'č' + i }));
    fs.writeFileSync(path.join(root, 'history.jsonl'), rows.join('\n') + '\n');
    const script = path.join(root, 'ctl.ps1');
    fs.writeFileSync(script, '$Dir = ' + JSON.stringify(root).replace(/"/g, "'") + '\n' + agent.ctlScript({ action: 'results', since: '2027-01-01T10:00:01.000Z', max: 1 }, SQLITE));
    const out = pwsh(script, []);
    const { _internal } = require('../lib/webhistory.js')({ meshServer: { datapath: root, debug() { } } , dispatch() { } });
    const r = _internal.parseOutput(out);
    assert.strictEqual(r.status.ok, true, out);
    assert.strictEqual(r.status.rows, 1);
    assert.strictEqual(r.status.more, true);
    assert.strictEqual(r.status.count, 3);
    assert.deepStrictEqual(r.rows.map((x) => x.url + ' ' + x.title), ['https://a2.hr/ č2']);
});

test('PowerShell: every script parses; deleting a folder never follows a link in it', { skip }, () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'mmweb-ps-'));
    const scripts = { collector: agent.collectorScript(), setup: agent.ctlScript({ action: 'setup', from: 'a', until: 'b', interval: 15, dns: true }), results: agent.ctlScript({ action: 'results', since: '', max: 1 }), stop: agent.ctlScript({ action: 'stop', deleteData: true, copiedUntil: '' }) };
    for (const k of Object.keys(scripts)) fs.writeFileSync(path.join(root, k + '.ps1'), scripts[k]);
    fs.writeFileSync(path.join(root, 'collector-lin.ps1'), agent.collectorScript(SQLITE));
    const check = path.join(root, 'check.ps1');
    fs.writeFileSync(check, [
        'param([string]$Root)',
        "foreach ($k in 'collector', 'setup', 'results', 'stop') {",
        "    $e = $null; [void][Management.Automation.Language.Parser]::ParseFile((Join-Path $Root ($k + '.ps1')), [ref]$null, [ref]$e)",
        "    if ($e.Count) { Write-Output ('PARSE ' + $k + ': ' + ($e | ForEach-Object { $_.Message + ' (line ' + $_.Extent.StartLineNumber + ')' }) -join '; ') }",
        '}',
        // SafeDelete from the collector, on a folder with a link to a folder outside it
        "$Dir = Join-Path $Root 'dir'; $MMWEB_NOMAIN = $true; . (Join-Path $Root 'collector-lin.ps1')",
        "New-Item -ItemType Directory (Join-Path $Dir 'sub') | Out-Null; New-Item -ItemType Directory (Join-Path $Root 'outside') | Out-Null",
        "Set-Content (Join-Path $Root 'outside/keep.txt') 'x'; Set-Content (Join-Path $Dir 'sub/a.txt') 'x'",
        "New-Item -ItemType SymbolicLink -Path (Join-Path $Dir 'link') -Target (Join-Path $Root 'outside') | Out-Null",
        "SafeDelete $Dir",
        "Write-Output ('GONE ' + (-not (Test-Path $Dir)) + ' KEPT ' + (Test-Path (Join-Path $Root 'outside/keep.txt')))"
    ].join('\n'));
    const out = pwsh(check, ['-Root', root]);
    assert.ok(!/PARSE/.test(out), out);
    assert.match(out, /GONE True KEPT True/);
});
