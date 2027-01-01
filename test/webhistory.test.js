"use strict";
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs'), os = require('os'), path = require('path'), zlib = require('zlib'), vm = require('vm');
const agent = require('../lib/agent.js');

const ADMIN = { _id: 'user//admin', name: 'admin', domain: '', siteadmin: 0xFFFFFFFF };
const NODES = [
    { _id: 'node//win1', name: 'PC-Racunovodstvo', meshid: 'mesh//office', osdesc: 'Microsoft Windows 11 Pro' },
    { _id: 'node//win2', name: 'PC-Skladiste', meshid: 'mesh//office', osdesc: 'Microsoft Windows 10 Pro' },
    { _id: 'node//lin', name: 'server1', meshid: 'mesh//office', osdesc: 'Ubuntu 24.04' }
];

// A plugin with a fake MeshCentral: agents answer with the output "reply(nodeid, params)" gives
function env(reply, opts) {
    opts = opts || {};
    const datapath = opts.datapath || fs.mkdtempSync(path.join(os.tmpdir(), 'mmweb-'));
    const sent = [], events = [];
    const webserver = {
        wsagents: opts.agents || { 'node//win1': {}, 'node//win2': {} },
        meshes: { 'mesh//office': { name: 'Ured', mtype: 2 } },
        GetNodeRights: () => 0xFFFFFFFF
    };
    const meshServer = {
        datapath, debug() { }, webserver,
        db: { GetAllTypeNoTypeField: (t, d, f) => f(null, NODES) },
        DispatchEvent: (targets, src, ev) => events.push(ev)
    };
    const plugin = require('../meshmasterweb.js').meshmasterweb({ parent: meshServer });
    // agents answer at once (the real dispatch needs a websocket)
    plugin.dispatch = function (nodeid, scripts, timeout, done) {
        if (webserver.wsagents[nodeid] == null) return 'offline';
        const m = /FromBase64String\('([^']*)'\)\) \| ConvertFrom-Json/.exec(scripts.win32.script);
        const params = JSON.parse(Buffer.from(m[1], 'base64').toString('utf8'));
        sent.push({ nodeid, params, timeout });
        const r = reply(nodeid, params);
        setImmediate(() => done(r));
        return null;
    };
    plugin.server_startup();
    return { plugin, wh: plugin.history, sent, events, webserver, datapath };
}
function out(status, rows) {
    let s = 'MMWS ' + JSON.stringify(Object.assign({ ok: true, warnings: [] }, status)) + '\r\n';
    if (rows && rows.length) s += 'MMWR ' + zlib.gzipSync(Buffer.from(rows.map((r) => JSON.stringify(r)).join('\n'))).toString('base64') + '\r\n';
    return { status: 'done', platform: 'win32', exitCode: 0, stdout: s, stderr: '' };
}
function fakeRes() {
    const r = { code: 200, headers: {}, body: null };
    r.set = (k, v) => { r.headers[k] = v; return r; };
    r.status = (c) => { r.code = c; return r; };
    r.sendStatus = (c) => { r.code = c; r.body = String(c); };
    r.send = (b) => { r.body = b; };
    r.json = () => JSON.parse(r.body);
    return r;
}
function get(plugin, query, user) { const res = fakeRes(); plugin.handleAdminReq({ query: Object.assign({ pin: 'meshmasterweb' }, query) }, res, user === undefined ? ADMIN : user); return res; }
function post(plugin, body, user, header) { const res = fakeRes(); plugin.handleAdminPostReq({ body, headers: header === false ? {} : { 'x-meshmasterweb': '1' } }, res, user || ADMIN); return res; }
const tick = () => new Promise((r) => setTimeout(r, 20));
async function until(f) { for (let i = 0; i < 200 && !f(); i++) await tick(); assert.ok(f(), 'timed out'); }
const visit = (t, v, url, user, br) => ({ t, type: 'visit', v, user: user || 'PC\\ana', br: br || 'chrome', prof: 'Default', url, title: 'Naslov ' + url });

test('agent scripts: no JS template pieces, parameters inside, the collector only with setup', () => {
    const setup = agent.ctlScript({ action: 'setup', from: 'a', until: 'b', interval: 15, dns: true });
    const results = agent.ctlScript({ action: 'results', since: '', max: 10 });
    assert.ok(!/\$\{|`/.test(agent.collectorScript()), 'no backticks or ${ in the PowerShell');
    assert.ok(setup.length > results.length + 10000, 'collector.ps1 is sent only with setup');
    assert.match(agent.collectorScript(), /\$SqliteDll = 'winsqlite3\.dll'\s+if \(\$SqliteDll -eq 'winsqlite3\.dll'\) \{ \$SqliteDll = Join-Path \(\[Environment\]::SystemDirectory\) 'winsqlite3\.dll' \}/, 'by its full path from System32');
    assert.ok(agent.collectorScript('libsqlite3.so.0').indexOf("$SqliteDll = 'libsqlite3.so.0'") > 0);
    assert.match(agent.collectorScript(), /PRAGMA trusted_schema = OFF/);
    assert.ok(!/__[A-Z]+__/.test(setup) && !/__[A-Z]+__/.test(results), 'every placeholder filled');
    // only SYSTEM and Administrators on the folder and the one above it, our own task only
    assert.match(setup, /SecureDir \(Split-Path -Parent \$Dir\) \$false\s+SecureDir \$Dir \$true/);
    assert.ok(!/icacls|Remove-Item -Recurse/.test(setup), 'no tool that follows links');
    assert.match(agent.collectorScript(), /function RemoveTask[\s\S]*if \(-not \$f\.ours\) \{ return \(ForeignMsg/);
});

test('period: limits', () => {
    const { cleanPeriod } = env(() => out({})).wh._internal;
    const now = Date.parse('2027-01-01T12:00:00Z'), day = 86400000;
    assert.ok(cleanPeriod({ until: new Date(now - 1000).toISOString(), interval: '15' }, now).error, 'the end in the past');
    assert.ok(cleanPeriod({ from: new Date(now + 2 * day).toISOString(), until: new Date(now + day).toISOString(), interval: '15' }, now).error, 'the end before the start');
    assert.ok(cleanPeriod({ until: new Date(now + 91 * day).toISOString(), interval: '15' }, now).error, 'longer than 90 days');
    assert.ok(cleanPeriod({ from: new Date(now - 31 * day).toISOString(), until: new Date(now + day).toISOString(), interval: '15' }, now).error, 'more than 30 days back');
    assert.ok(cleanPeriod({ until: new Date(now + day).toISOString(), interval: '7' }, now).error, 'an interval that is not offered');
    const p = cleanPeriod({ from: new Date(now - 2 * day).toISOString(), until: new Date(now + 90 * day).toISOString(), interval: '30', dns: '1' }, now);
    assert.deepStrictEqual(p, { from: now - 2 * day, until: now + 90 * day, interval: 30, dns: true });
    assert.strictEqual(cleanPeriod({ until: new Date(now + day).toISOString(), interval: '15', dns: '0' }, now).dns, false);
});

test('helpers: domains, output', () => {
    const { hostOf, domainKey } = env(() => out({})).wh._internal;
    assert.strictEqual(hostOf('https://www.Index.hr:443/a?b'), 'index.hr');
    assert.strictEqual(hostOf('http://user:pw@intranet.local/x'), 'intranet.local');
    assert.strictEqual(hostOf('ftp://[::1]/'), '[::1]');
    assert.strictEqual(hostOf('not a url'), '');
    assert.strictEqual(domainKey('WWW.Example.COM.'), 'example.com');
});

test('site administrators only; POST needs the header', () => {
    const { plugin } = env(() => out({}));
    const ana = { _id: 'user//ana', name: 'ana', domain: '', siteadmin: 0 };
    assert.strictEqual(get(plugin, {}, ana).code, 401);
    assert.strictEqual(get(plugin, { api: 'list' }, ana).code, 401);
    assert.strictEqual(get(plugin, {}, null).code, 401);
    assert.strictEqual(post(plugin, { api: 'start' }, ana).code, 401);
    assert.strictEqual(post(plugin, { api: 'start' }, ADMIN, false).code, 403);
    const page = get(plugin, {});
    assert.strictEqual(page.code, 200);
    assert.match(page.body, /Posjećene web stranice/);
    assert.match(page.body, /X-MeshMasterWeb/);
});

test('picker: Windows computers only', () => {
    const { plugin } = env(() => out({}));
    const list = get(plugin, { api: 'nodes' }).json().nodes;
    assert.deepStrictEqual(list.map((n) => n.name + ' ' + n.online), ['PC-Racunovodstvo true', 'PC-Skladiste true']);
});

test('start, copies of the data, stop, delete', async () => {
    const remote = { 'node//win1': [], 'node//win2': [] };
    const e = env(function (nodeid, p) {
        if (p.action === 'results') {
            const all = remote[nodeid].filter((r) => !p.since || r.t > p.since);
            return out({ rows: Math.min(all.length, p.max), more: all.length > p.max, count: remote[nodeid].length, state: { lastRun: '2027-01-01T10:00:00.000Z', sources: [{ user: 'PC\\ana', br: 'chrome', prof: 'Default', n: 1 }] } }, all.slice(0, p.max));
        }
        if (p.action === 'stop') return out({ count: remote[nodeid].length, deleted: !!p.deleteData });
        return out({ task: { exists: true, ours: true, state: 'Ready' } });
    }, { agents: { 'node//win1': {} } });
    const { plugin, wh, sent, events } = e;
    const now = Date.now();
    let r = post(plugin, { api: 'start', nodeids: 'node//win1,node//win2,node//nope', from: '', until: new Date(now + 7 * 86400000).toISOString(), interval: '15', dns: '1' });
    await tick();
    r = r.json();
    assert.strictEqual(r.started, 1);
    assert.strictEqual(r.queued, 1, 'offline: waits for the computer');
    assert.strictEqual(r.errors.length, 1);
    assert.strictEqual(sent[0].params.action, 'setup');
    assert.strictEqual(sent[0].params.interval, 15);
    assert.strictEqual(sent[0].params.dns, true);
    assert.ok(events.some((ev) => /praćenje web stranica pokrenuto/.test(ev.msg) && ev.nodeid === 'node//win1'), 'in the device events');
    let list = get(plugin, { api: 'list' }).json().nodes;
    assert.deepStrictEqual(list.map((n) => n.name + ' ' + n.status).sort(), ['PC-Racunovodstvo active', 'PC-Skladiste waiting']);

    // the offline one connects: its setup runs then
    e.webserver.wsagents['node//win2'] = {};
    plugin.hook_agentCoreIsStable({ dbNodeKey: 'node//win2' });
    await tick();
    assert.strictEqual(sent.filter((s) => s.nodeid === 'node//win2' && s.params.action === 'setup').length, 1);
    assert.strictEqual(get(plugin, { api: 'list' }).json().nodes.find((n) => n.id === 'node//win2').status, 'active');

    // copies: only what is new, several rounds when there is more
    const t0 = Date.parse('2027-01-01T10:00:00Z');
    for (let i = 0; i < 12000; i++) remote['node//win1'].push(visit(new Date(t0 + i).toISOString(), new Date(now - 3600000 + i).toISOString(), 'https://www.index.hr/' + i));
    assert.strictEqual(post(plugin, { api: 'refresh', id: 'node//win1' }).json().ok, true);
    await until(() => wh._internal.state().nodes['node//win1'].op.status !== 'running');
    const st = wh._internal.state().nodes['node//win1'];
    assert.strictEqual(st.count, 12000);
    assert.strictEqual(wh._internal.readRows('node//win1').length, 12000);
    assert.strictEqual(sent.filter((s) => s.params.action === 'results').length, 3, '5000 + 5000 + 2000');
    remote['node//win1'].push(visit('2027-01-01T11:00:00.000Z', new Date(now - 1000).toISOString(), 'https://github.com/'));
    post(plugin, { api: 'refresh', id: 'node//win1' });
    await until(() => wh._internal.state().nodes['node//win1'].op.status !== 'running');
    assert.strictEqual(wh._internal.readRows('node//win1').length, 12001, 'no row twice');
    assert.strictEqual(sent[sent.length - 1].params.since, '2027-01-01T10:00:11.999Z');
    list = get(plugin, { api: 'list' }).json().nodes;
    assert.strictEqual(list.find((n) => n.id === 'node//win1').sources[0].br, 'chrome');

    // stop: first the last copy, then the task off; the data stays
    remote['node//win1'].push(visit('2027-01-01T12:00:00.000Z', new Date(now - 500).toISOString(), 'https://hnb.hr/'));
    post(plugin, { api: 'stop', id: 'node//win1' });
    await until(() => wh._internal.state().nodes['node//win1'].op.status !== 'running');
    const acts = sent.slice(-2).map((s) => s.params.action);
    assert.deepStrictEqual(acts, ['results', 'stop']);
    assert.deepStrictEqual([sent[sent.length - 1].params.deleteData, sent[sent.length - 1].params.copiedUntil], [true, '2027-01-01T12:00:00.000Z'], 'the computer deletes its data only if the server has all of it');
    assert.ok(wh._internal.state().nodes['node//win1'].cleaned);
    assert.strictEqual(wh._internal.readRows('node//win1').length, 12002);
    assert.strictEqual(get(plugin, { api: 'list' }).json().nodes.find((n) => n.id === 'node//win1').status, 'done');
    assert.strictEqual(post(plugin, { api: 'stop', id: 'node//win1' }).code, 400, 'already stopped');
    assert.ok(events.some((ev) => /zaustavljeno/.test(ev.msg)));

    // delete: the server's data at once, the computer's folder with stop + deleteData
    post(plugin, { api: 'delete', id: 'node//win1' });
    await until(() => wh._internal.state().nodes['node//win1'] === undefined);
    assert.strictEqual(wh._internal.readRows('node//win1').length, 0);
    assert.strictEqual(sent[sent.length - 1].params.deleteData, true);
    assert.strictEqual(wh._internal.state().nodes['node//win1'], undefined);
    assert.ok(events.some((ev) => /obrisani/.test(ev.msg)));
    wh.stop();
});

test('automatic copies: every interval, and once after the end of the period', () => {
    const { wh } = env(() => out({}));
    const { due } = wh._internal;
    const now = Date.now(), min = 60000;
    const n = { queue: [], started: now - 3600000, from: now - 3600000, until: now + 3600000, interval: 15, fetched: now - 10 * min };
    assert.strictEqual(due(n, now), false);
    n.fetched = now - 16 * min;
    assert.strictEqual(due(n, now), true);
    n.op = { status: 'running' };
    assert.strictEqual(due(n, now), false, 'not while something runs');
    delete n.op;
    n.until = now - min;
    assert.strictEqual(due(n, now), false, 'right after the end: the computer\'s last run first');
    n.until = now - 3 * min; n.fetched = now - 16 * min;
    assert.strictEqual(due(n, now), true);
    n.final = true;
    assert.strictEqual(due(n, now), false, 'after the last copy: no more');
});

test('data: filters, domains, DNS, CSV, audit, retention', async () => {
    const e = env(() => out({}));
    const { plugin, wh, events } = e;
    const now = Date.now(), h = 3600000;
    const st = wh._internal.state();
    st.nodes['node//win1'] = { queue: [], name: 'PC-Racunovodstvo', mesh: 'Ured', meshid: 'mesh//office', from: now - 50 * 86400000, until: now + h, interval: 15, count: 0, started: now - 50 * 86400000, fetched: now };
    st.nodes['node//win2'] = { queue: [], name: 'PC-Skladiste', mesh: 'Ured', meshid: 'mesh//office', from: now - h, until: now + h, interval: 15, count: 0, started: now - h, fetched: now };
    st.nodes['node/other/x'] = { queue: [], name: 'Other domain', from: now - h, until: now + h, interval: 15, count: 0 };
    const iso = (t) => new Date(t).toISOString();
    const rows1 = [
        visit(iso(now - 5 * h), iso(now - 5 * h), 'https://www.index.hr/vijesti', 'PC\\ana', 'chrome'),
        visit(iso(now - 4 * h), iso(now - 4 * h), 'https://sport.index.hr/nogomet', 'PC\\marko', 'edge'),
        visit(iso(now - 3 * h), iso(now - 3 * h), 'https://github.com/po2', 'PC\\ana', 'firefox'),
        visit(iso(now - 2 * h), iso(now - 40 * 86400000), 'https://old.hr/', 'PC\\ana', 'chrome'),
        { t: iso(now - h), type: 'dns', d: 'www.index.hr', n: 7, from: iso(now - 6 * h), to: iso(now - h), proc: 'chrome' },
        { t: iso(now - h + 1), type: 'dns', d: 'telemetry.example.com', n: 2, from: iso(now - 2 * h), to: iso(now - h), proc: 'svchost' }
    ];
    fs.mkdirSync(path.dirname(wh._internal.rowsFile('node//win1')), { recursive: true });
    fs.writeFileSync(wh._internal.rowsFile('node//win1'), rows1.map((r) => JSON.stringify(r)).join('\n') + '\n');
    fs.writeFileSync(wh._internal.rowsFile('node//win2'), JSON.stringify(visit(iso(now - h), iso(now - h), 'https://www.njuskalo.hr/', 'PC\\ivan', 'chrome')) + '\n');
    fs.writeFileSync(wh._internal.rowsFile('node/other/x'), JSON.stringify(visit(iso(now - h), iso(now - h), 'https://secret.hr/', 'X\\y', 'chrome')) + '\n');

    let d = get(plugin, { api: 'data', kind: 'visits', ids: 'all' }).json();
    assert.strictEqual(d.total, 5, 'the other domain\'s computer is not shown');
    assert.strictEqual(d.visits[0].url, 'https://www.njuskalo.hr/', 'newest first');
    assert.deepStrictEqual(d.users, ['PC\\ana', 'PC\\ivan', 'PC\\marko']);
    assert.strictEqual(get(plugin, { api: 'data', ids: 'node//win1', user: 'PC\\marko' }).json().total, 1);
    assert.strictEqual(get(plugin, { api: 'data', ids: 'node//win1', br: 'firefox' }).json().visits[0].d, 'github.com');
    assert.strictEqual(get(plugin, { api: 'data', ids: 'node//win1', domain: 'index.hr' }).json().total, 2, 'a domain with its subdomains');
    assert.strictEqual(get(plugin, { api: 'data', ids: 'node//win1', q: 'INDEX nogomet' }).json().total, 1, 'every word');
    assert.strictEqual(get(plugin, { api: 'data', ids: 'node//win1', from: iso(now - 4.5 * h), to: iso(now - 3.5 * h) }).json().total, 1);
    assert.strictEqual(get(plugin, { api: 'data', ids: 'node/other/x' }).json().total, 0);

    d = get(plugin, { api: 'data', kind: 'domains', ids: 'node//win1' }).json();
    assert.deepStrictEqual(d.domains.map((x) => x.d + ' ' + x.visits + ' ' + x.dns), ['index.hr 1 7', 'github.com 1 0', 'old.hr 1 0', 'sport.index.hr 1 0', 'telemetry.example.com 0 2']);
    d = get(plugin, { api: 'data', kind: 'dns', ids: 'node//win1', q: 'svchost' }).json();
    assert.deepStrictEqual(d.dns.map((x) => x.d + ' ' + x.n), ['telemetry.example.com 2']);

    // every look is in the device's events, at most once in 15 minutes per user and computer; each CSV always
    const looks = events.filter((ev) => /pregled posjećenih/.test(ev.msg));
    assert.deepStrictEqual(looks.map((ev) => ev.nodeid).sort(), ['node//win1', 'node//win2']);
    assert.strictEqual(looks[0].username, 'admin');
    const csv = get(plugin, { api: 'csv', kind: 'visits', ids: 'node//win1' });
    assert.match(csv.headers['Content-Disposition'], /web-posjete-PC-Racunovodstvo-/);
    assert.ok(csv.body.startsWith('\ufeffVrijeme;Računalo;Grupa;Korisnik;Preglednik;Profil;Domena;Naslov;Adresa (URL)\r\n'));
    assert.strictEqual(csv.body.trim().split('\r\n').length, 5);
    get(plugin, { api: 'csv', kind: 'domains', ids: 'node//win1' });
    assert.strictEqual(events.filter((ev) => /CSV/.test(ev.msg)).length, 2);

    // retention: rows older than 30 days are deleted
    wh.prune();
    assert.strictEqual(wh._internal.readRows('node//win1').length, 5);
    assert.ok(!wh._internal.readRows('node//win1').some((r) => r.url === 'https://old.hr/'));
    // a computer whose monitoring ended more than 30 days ago, with nothing left: off the list
    st.nodes['node//win2'].final = true; st.nodes['node//win2'].until = now - 31 * 86400000;
    fs.writeFileSync(wh._internal.rowsFile('node//win2'), JSON.stringify(visit(iso(now - 32 * 86400000), iso(now - 32 * 86400000), 'https://x.hr/')) + '\n');
    wh.prune();
    assert.strictEqual(st.nodes['node//win2'], undefined);
    wh.stop();
});

test('a computer that is not Windows', async () => {
    const { plugin, wh } = env(() => ({ status: 'done', platform: 'linux', exitCode: 0, stdout: '', stderr: '' }));
    post(plugin, { api: 'start', nodeids: 'node//win1', until: new Date(Date.now() + 86400000).toISOString(), interval: '15' });
    await tick();
    const n = get(plugin, { api: 'list' }).json().nodes[0];
    assert.strictEqual(n.status, 'error');
    assert.match(n.op.error, /samo na Windowsima/);
    wh.stop();
});

test('the state survives a restart; a running operation becomes an error', () => {
    const datapath = fs.mkdtempSync(path.join(os.tmpdir(), 'mmweb-'));
    fs.writeFileSync(path.join(datapath, 'meshmaster-webhistory.json'), JSON.stringify({ nodes: { 'node//win1': { name: 'PC', from: 1, until: Date.now() + 1000, interval: 15, op: { action: 'results', status: 'running', label: 'Dohvat podataka' } } } }));
    const { wh } = env(() => out({}), { datapath });
    const n = wh._internal.state().nodes['node//win1'];
    assert.strictEqual(n.op.status, 'error');
    assert.deepStrictEqual(n.queue, []);
    wh.stop();
});

test('browser: the menu item only for site administrators, and the panel flags of the other plugins', () => {
    const plugin = env(() => out({})).plugin;
    const src = plugin.exports.map((k) => 'pluginHandler.meshmasterweb.' + k + ' = ' + plugin[k].toString() + ';').join('\n');
    function page(user) {
        const els = {}, timers = [];
        const mk = (tag) => {
            const e = { tagName: tag, style: {}, children: [], attrs: {}, classList: { set: {}, add(c) { this.set[c] = 1; }, remove(c) { delete this.set[c]; }, contains(c) { return !!this.set[c]; } } };
            e.setAttribute = (k, v) => { e.attrs[k] = v; }; e.getAttribute = (k) => (e.attrs[k] === undefined ? null : e.attrs[k]);
            e.appendChild = (c) => { e.children.push(c); if (c.id) els[c.id] = c; return c; };
            e.remove = () => { e.removed = true; };
            e.querySelector = (s) => (s === 'nav' ? nav : null);
            return e;
        };
        const nav = mk('nav'), bar = mk('div');
        els.page_leftbar = bar;
        const ctx = {
            document: { getElementById: (id) => { for (const c of nav.children) if (c.id === id) return c; return els[id] || null; }, createElement: mk, querySelector: () => null, querySelectorAll: () => [] },
            window: { sessionStorage: { getItem: () => null, setItem() { }, removeItem() { } } },
            setInterval: (f) => { timers.push(f); return timers.length; }, clearInterval() { }, setTimeout() { },
            userinfo: null, pluginHandler: { meshmasterweb: {} }
        };
        vm.createContext(ctx);
        vm.runInContext(src, ctx);
        ctx.pluginHandler.meshmasterweb.onWebUIStartupEnd();
        const item = nav.children.find((c) => c.id === 'LeftMenuMeshMasterWeb');
        assert.strictEqual(item.style.display, 'none', 'hidden until MeshCentral has the user\'s rights');
        ctx.userinfo = user;
        timers[0]();
        return { item, ctx };
    }
    assert.strictEqual(page({ siteadmin: 0xFFFFFFFF }).item.style.display, '');
    assert.strictEqual(page({ siteadmin: 0 }).item.removed, true);
});

test('the end of the period: the last copy, then nothing stays on the computer (again if it had something new)', async () => {
    let finished = false, notCopied = 1;
    const e = env(function (nodeid, p) {
        if (p.action === 'results') return out({ rows: 0, more: false, state: finished ? { finished: '2027-01-01T00:00:00.000Z' } : {} });
        if (p.action === 'stop') { if (notCopied-- > 0) return out({ notCopied: true }); return out({ deleted: true }); }
        return out({});
    }, { agents: { 'node//win1': {} } });
    const { plugin, wh, sent } = e;
    post(plugin, { api: 'start', nodeids: 'node//win1', until: new Date(Date.now() + 86400000).toISOString(), interval: '15' });
    await until(() => wh._internal.state().nodes['node//win1'].op.status === 'done');
    post(plugin, { api: 'refresh', id: 'node//win1' });
    await until(() => wh._internal.state().nodes['node//win1'].op.status === 'done');
    assert.ok(!sent.some((s) => s.params.action === 'stop'), 'not while the period runs');
    finished = true;
    post(plugin, { api: 'refresh', id: 'node//win1' });
    await until(() => wh._internal.state().nodes['node//win1'].cleaned);
    const n = wh._internal.state().nodes['node//win1'];
    assert.strictEqual(n.final, true);
    assert.deepStrictEqual(sent.slice(-4).map((s) => s.params.action), ['results', 'stop', 'results', 'stop'], 'new data on the computer: copied again first');
    assert.strictEqual(n.op.action, 'cleanup');
    const row = get(plugin, { api: 'list' }).json().nodes[0];
    assert.strictEqual(row.status, 'done');
    assert.ok(row.cleaned);
    wh.stop();
});

test('rights: only the computers on which the user may run commands', async () => {
    const e = env(() => out({}));
    const { plugin, wh, webserver } = e;
    const now = Date.now();
    const st = wh._internal.state();
    st.nodes['node//win1'] = { queue: [], name: 'A', meshid: 'mesh//office', from: now, until: now + 3600000, interval: 15, count: 0 };
    st.nodes['node//win2'] = { queue: [], name: 'B', meshid: 'mesh//hr', from: now, until: now + 3600000, interval: 15, count: 0 };
    fs.mkdirSync(path.dirname(wh._internal.rowsFile('node//win2')), { recursive: true });
    fs.writeFileSync(wh._internal.rowsFile('node//win2'), JSON.stringify(visit(new Date(now).toISOString(), new Date(now).toISOString(), 'https://hr.hr/')) + '\n');
    webserver.GetNodeRights = (user, meshid) => (meshid === 'mesh//hr' ? 0x00100000 : 0xFFFFFFFF);    // only "device details" there
    assert.deepStrictEqual(get(plugin, { api: 'list' }).json().nodes.map((n) => n.name), ['A']);
    assert.strictEqual(get(plugin, { api: 'data', ids: 'all' }).json().total, 0);
    assert.strictEqual(get(plugin, { api: 'data', ids: 'node//win2' }).json().total, 0);
    assert.strictEqual(post(plugin, { api: 'stop', id: 'node//win2' }).code, 404);
    assert.strictEqual(post(plugin, { api: 'delete', id: 'node//win2' }).code, 404);
    assert.strictEqual(wh._internal.readRows('node//win2').length, 1, 'not deleted');
    // the device moved to a group where the user has rights: the agent's own group counts
    webserver.wsagents['node//win2'] = { dbMeshKey: 'mesh//office' };
    assert.deepStrictEqual(get(plugin, { api: 'list' }).json().nodes.map((n) => n.name).sort(), ['A', 'B']);
    wh.stop();
});

test('rows from the computer: only known fields, checked and cut; a limit per computer', async () => {
    let send = [];
    const e = env((nodeid, p) => out({ rows: send.length, more: false }, send), { agents: { 'node//win1': {} } });
    const { plugin, wh } = e;
    const { cleanRow } = wh._internal;
    const t = '2027-01-01T10:00:00.000Z';
    assert.strictEqual(cleanRow(Object.assign(visit(t, t, 'javascript:alert(1)'), {})), null);
    assert.strictEqual(cleanRow(visit(t, 'yesterday', 'https://a.hr/')), null);
    assert.strictEqual(cleanRow(visit('x', t, 'https://a.hr/')), null);
    assert.strictEqual(cleanRow(visit(t, t, 'https://a.hr/', 'u', 'opera')), null);
    assert.strictEqual(cleanRow({ t, type: 'dns', d: '<b>x</b>', n: 1, from: t, to: t }), null);
    assert.strictEqual(cleanRow({ t, type: 'other' }), null);
    const v = cleanRow(Object.assign(visit(t, t, 'https://a.hr/' + 'x'.repeat(5000)), { title: 'a\u0000b'.repeat(400), evil: { big: 1 }, user: 7 }));
    assert.deepStrictEqual(Object.keys(v), ['t', 'type', 'v', 'user', 'br', 'prof', 'url', 'title']);
    assert.strictEqual(v.url.length, 2048);
    assert.strictEqual(v.title.length, 512);
    assert.ok(!/\u0000/.test(v.title));
    assert.strictEqual(v.user, '');

    post(plugin, { api: 'start', nodeids: 'node//win1', until: new Date(Date.now() + 86400000).toISOString(), interval: '15' });
    await until(() => wh._internal.state().nodes['node//win1'].op.status === 'done');
    send = [visit('2027-01-01T10:00:01.000Z', t, 'https://ok.hr/'), { t: '2027-01-01T10:00:02.000Z', type: 'visit', url: 'bad' }];
    post(plugin, { api: 'refresh', id: 'node//win1' });
    await until(() => wh._internal.state().nodes['node//win1'].op.status === 'done');
    const n = wh._internal.state().nodes['node//win1'];
    assert.strictEqual(wh._internal.readRows('node//win1').length, 1);
    assert.strictEqual(n.lastT, '2027-01-01T10:00:02.000Z', 'a bad row is not asked for again');
    // the limit: nothing more is kept, an error instead
    fs.writeFileSync(wh._internal.rowsFile('node//win1'), '');
    fs.truncateSync(wh._internal.rowsFile('node//win1'), 200 * 1024 * 1024);
    send = [visit('2027-01-01T10:00:03.000Z', t, 'https://more.hr/')];
    post(plugin, { api: 'refresh', id: 'node//win1' });
    await until(() => n.op.status !== 'running');
    assert.strictEqual(n.op.status, 'error');
    assert.match(n.op.error, /ograničenje od 200 MB/);
    assert.strictEqual(fs.statSync(wh._internal.rowsFile('node//win1')).size, 200 * 1024 * 1024);
    fs.unlinkSync(wh._internal.rowsFile('node//win1'));
    wh.stop();
});
