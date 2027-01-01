/**
 * Mesh Master - Web History: the server side.
 *
 * Monitoring is started on chosen Windows computers for a chosen period. Each computer collects the visited
 * pages itself (scheduled task, lib/agent.js) and keeps them until the server copies them: every
 * "interval" minutes while it is online, and once more at the end of the period.
 *
 *   meshcentral-data/meshmaster-webhistory.json        the computers: period, state, last copy
 *   meshcentral-data/meshmaster-webhistory/<sha1>.jsonl the rows copied from one computer
 *
 * Rows older than KEEP_DAYS days are deleted (by the time of the visit / the DNS query).
 * Site administrators only. Every look at the data is written to the device's events.
 */
"use strict";

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const zlib = require('zlib');
const { ctlScript } = require('./agent.js');

const SITERIGHT_ADMIN = 0xFFFFFFFF;
const MESHRIGHT_AGENTCONSOLE = 0x00000010;
const MESHRIGHT_REMOTECOMMAND = 0x00020000;
const KEEP_DAYS = 30;
const MAX_DAYS = 90;              // longest period
const MAX_PAST_DAYS = 30;         // how far back the period may start (the browsers' history is read from "from")
const INTERVALS = [5, 10, 15, 30, 60, 120, 240];
const FETCH_ROWS = 5000;
const SHOW_ROWS = 3000;           // rows on the page (the CSV has all of them)
const AUDIT_EVERY = 15 * 60000;   // a look at the same computer's data is written at most this often per user
const TIMEOUT = { setup: 300, status: 90, results: 240, stop: 120 };
const OP_LABEL = { setup: 'Pokretanje', status: 'Provjera', results: 'Dohvat podataka', stop: 'Zaustavljanje', delete: 'Brisanje', cleanup: 'Brisanje podataka s računala' };
const MAX_NODE_BYTES = 200 * 1024 * 1024;      // the server keeps at most this much of one computer
const FINAL_AFTER = 3 * 86400000;              // the computer never reported the end of the period: the last copy this long after it
const ISO = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,7})?Z$/;
const BROWSERS = { chrome: 'Chrome', edge: 'Edge', firefox: 'Firefox' };

function num(v) { const n = Number(v); return Number.isFinite(n) ? n : null; }
function iso(ms) { return new Date(ms).toISOString(); }

// stdout of the control script -> { status, rows }
function parseOutput(stdout) {
    const r = { status: null, rows: [] };
    for (const line of String(stdout || '').split(/\r?\n/)) {
        if (line.startsWith('MMWS ')) { try { r.status = JSON.parse(line.substring(5)); } catch (ex) { } }
        else if (line.startsWith('MMWR ')) {
            const text = zlib.gunzipSync(Buffer.from(line.substring(5).trim(), 'base64')).toString('utf8');
            for (const l of text.split('\n')) { if (l.startsWith('{')) { try { r.rows.push(JSON.parse(l)); } catch (ex) { } } }
        }
    }
    return r;
}

// "https://www.Example.com:8080/a" -> "example.com" (without "www.")
function hostOf(url) {
    const m = /^[a-z]+:\/\/(?:[^@\/?#]*@)?(\[[^\]]*\]|[^:\/?#]*)/i.exec(String(url || ''));
    return m ? domainKey(m[1]) : '';
}
function domainKey(d) { return String(d || '').toLowerCase().replace(/\.$/, '').replace(/^www\./, ''); }

// A row as the computer sent it -> what the server keeps, or null. The computer is not trusted: only the known
// fields, of the right type and length (a computer taken over by someone could send anything)
function text(v, max) { return (typeof v === 'string') ? v.replace(/[\x00-\x1f\x7f]/g, ' ').substring(0, max) : ''; }
function isoOk(v) { return (typeof v === 'string') && ISO.test(v) && Number.isFinite(Date.parse(v)); }
function cleanRow(r) {
    if ((r == null) || (typeof r !== 'object') || !isoOk(r.t)) return null;
    if (r.type === 'visit') {
        const url = text(r.url, 2048);
        if (!isoOk(r.v) || !/^(https?|ftp):\/\//i.test(url) || !BROWSERS[r.br]) return null;
        return { t: r.t, type: 'visit', v: r.v, user: text(r.user, 256), br: r.br, prof: text(r.prof, 128), url: url, title: text(r.title, 512) };
    }
    if (r.type === 'dns') {
        const d = text(r.d, 255).toLowerCase(), n = Number(r.n);
        if (!/^[a-z0-9_.\-]+$/.test(d) || !Number.isInteger(n) || (n < 1) || (n > 10000000) || !isoOk(r.from) || !isoOk(r.to)) return null;
        return { t: r.t, type: 'dns', d: d, n: n, from: r.from, to: r.to, proc: text(r.proc, 128) };
    }
    return null;
}

// the time a row is about: the visit, or the last DNS query
function rowTime(r) { return Date.parse(r.type === 'dns' ? (r.to || r.t) : (r.v || r.t)); }

// Validated period from the form. Returns { from, until, interval, dns } or { error }
function cleanPeriod(p, now) {
    const from = (p.from ? Date.parse(p.from) : now), until = Date.parse(p.until);
    if (!Number.isFinite(from) || !Number.isFinite(until)) return { error: 'Upišite početak i kraj razdoblja.' };
    const start = Math.max(from, now - MAX_PAST_DAYS * 86400000 - 60000);
    if (from < now - MAX_PAST_DAYS * 86400000 - 60000) return { error: 'Razdoblje može početi najviše ' + MAX_PAST_DAYS + ' dana unatrag.' };
    if (until <= now + 60000) return { error: 'Kraj razdoblja mora biti u budućnosti.' };
    if (until <= start) return { error: 'Kraj razdoblja mora biti nakon početka.' };
    if (until - Math.max(start, now) > MAX_DAYS * 86400000 + 60000) return { error: 'Praćenje može trajati najviše ' + MAX_DAYS + ' dana.' };
    const interval = parseInt(p.interval, 10);
    if (INTERVALS.indexOf(interval) < 0) return { error: 'Neispravan interval čitanja.' };
    return { from: start, until: until, interval: interval, dns: (p.dns === true) || (p.dns === '1') || (p.dns === 'true') };
}

module.exports = function (plugin) {
    const ms = plugin.meshServer;
    const wh = {};
    const dataDir = ms.datapath || '.';
    const stateFile = path.join(dataDir, 'meshmaster-webhistory.json');
    const rowsDir = path.join(dataDir, 'meshmaster-webhistory');
    let state = { nodes: {} };
    let saveTimer = null;
    const audited = {};       // user + node -> time of the last audit entry

    function ws() { return ms.webserver; }
    function isSiteAdmin(user) { return (user != null) && (user.siteadmin === SITERIGHT_ADMIN); }
    function canRun(rights) { return (rights === SITERIGHT_ADMIN) || ((rights & MESHRIGHT_REMOTECOMMAND) !== 0) || ((rights & MESHRIGHT_AGENTCONSOLE) !== 0); }
    function domainOf(nodeid) { return String(nodeid).split('/')[1] || ''; }
    function userDomain(user) { return (typeof user.domain === 'string') ? user.domain : ''; }
    function log(m) { try { ms.debug('plugins', 'meshmasterweb: ' + m); } catch (ex) { } }

    // ---------------------------------------------------------------- persistence

    function load() {
        try { state = Object.assign(state, JSON.parse(fs.readFileSync(stateFile, 'utf8'))); } catch (ex) { }
        if ((state.nodes == null) || (typeof state.nodes !== 'object')) state.nodes = {};
        for (const id in state.nodes) {
            const n = state.nodes[id];
            if (!Array.isArray(n.queue)) n.queue = [];
            if (n.op && n.op.status === 'running') { n.op.status = 'error'; n.op.error = 'Server je ponovno pokrenut prije odgovora računala.'; }
        }
    }
    function save() {
        if (saveTimer) return;
        saveTimer = setTimeout(function () {
            saveTimer = null;
            try { fs.writeFileSync(stateFile + '.tmp', JSON.stringify(state)); fs.renameSync(stateFile + '.tmp', stateFile); }
            catch (ex) { console.log('meshmasterweb: cannot save the state: ' + ex); }
        }, 500);
        if (saveTimer.unref) saveTimer.unref();
    }
    wh.flush = function () {
        if (saveTimer) { clearTimeout(saveTimer); saveTimer = null; }
        try { fs.writeFileSync(stateFile + '.tmp', JSON.stringify(state)); fs.renameSync(stateFile + '.tmp', stateFile); } catch (ex) { }
    };

    function rowsFile(nodeid) { return path.join(rowsDir, crypto.createHash('sha1').update(nodeid).digest('hex') + '.jsonl'); }
    function readRows(nodeid) {
        let text = '';
        try { text = fs.readFileSync(rowsFile(nodeid), 'utf8'); } catch (ex) { return []; }
        const rows = [];
        for (const l of text.split('\n')) { if (l.startsWith('{')) { try { rows.push(JSON.parse(l)); } catch (ex) { } } }
        return rows;
    }
    function appendRows(nodeid, rows) {
        if (rows.length === 0) return;
        fs.mkdirSync(rowsDir, { recursive: true });
        fs.appendFileSync(rowsFile(nodeid), rows.map((r) => JSON.stringify(r)).join('\n') + '\n');
    }
    function deleteRows(nodeid) { try { fs.unlinkSync(rowsFile(nodeid)); } catch (ex) { } }

    // Rows older than KEEP_DAYS days are deleted; so are computers whose monitoring ended that long ago
    wh.prune = function (now) {
        now = now || Date.now();
        const limit = now - KEEP_DAYS * 86400000;
        for (const id of Object.keys(state.nodes)) {
            const n = state.nodes[id];
            const rows = readRows(id);
            const keep = rows.filter((r) => !(rowTime(r) < limit));
            if (keep.length !== rows.length) {
                try {
                    if (keep.length === 0) deleteRows(id);
                    else { fs.writeFileSync(rowsFile(id) + '.tmp', keep.map((r) => JSON.stringify(r)).join('\n') + '\n'); fs.renameSync(rowsFile(id) + '.tmp', rowsFile(id)); }
                    n.count = keep.length;
                    log('deleted ' + (rows.length - keep.length) + ' old rows of ' + id);
                } catch (ex) { console.log('meshmasterweb: cannot delete old rows: ' + ex); }
            }
            if (n.final && (n.until < limit) && (keep.length === 0) && (n.queue.length === 0)) delete state.nodes[id];
        }
        save();
    };

    // ---------------------------------------------------------------- operations on the computers

    function nodeEntry(nodeid, node) {
        let n = state.nodes[nodeid];
        if (n == null) n = state.nodes[nodeid] = { queue: [], lastT: '', count: 0 };
        if (node) {
            n.name = node.name; n.meshid = node.meshid;
            const m = ws().meshes[node.meshid];
            n.mesh = m ? m.name : '';
        }
        if (!Array.isArray(n.queue)) n.queue = [];
        return n;
    }

    function applyStatus(n, s) {
        if (s == null) return;
        if (s.task) n.task = s.task;
        n.remote = {
            state: s.state || null,
            count: num(s.count), bytes: num(s.bytes),
            config: s.config ? { from: s.config.from, until: s.config.until, interval: num(s.config.interval), dns: !!s.config.dns, dnsPrev: s.config.dnsPrev || null } : null,
            now: s.now || null
        };
        n.statusTime = Date.now();
    }

    // Runs one action on the computer. done(err, parsedOutput)
    function run(nodeid, params, done) {
        const timeout = TIMEOUT[params.action] || 120;
        return plugin.dispatch(nodeid, { win32: { shell: 'powershell', script: ctlScript(params) } }, timeout, function (r) {
            if (r.status !== 'done') return done(r.error || 'Greška', null);
            if ((r.platform != null) && (r.platform !== 'win32')) return done('Praćenje web stranica podržano je samo na Windowsima.', null);
            let out;
            try { out = parseOutput(r.stdout); } catch (ex) { return done('Ne mogu obraditi odgovor računala: ' + ex.message, null); }
            if (out.status == null) return done('Računalo nije vratilo rezultat. ' + String(r.stderr || r.stdout || '').trim().substring(0, 500), null);
            if (out.status.ok === false) return done(out.status.error || 'Greška na računalu', out);
            done(null, out);
        });
    }

    function setOp(n, action, status, error, warnings) {
        n.op = { action: action, label: OP_LABEL[action] || action, status: status, error: error || null, warnings: warnings || [], time: Date.now() };
        save();
    }

    // Copies the new rows from the computer, FETCH_ROWS at a time. cb(err)
    function fetchResults(nodeid, round, cb) {
        const n = state.nodes[nodeid];
        const err = run(nodeid, { action: 'results', since: n.lastT || '', max: FETCH_ROWS }, function (e, out) {
            if (out) applyStatus(n, out.status);
            if (e) return cb(e);
            // new lines only; the last "t" of all of them, also of the ones not kept (they are not asked for again)
            let last = n.lastT || '';
            const rows = [];
            for (const r of out.rows) {
                if (!r || !isoOk(r.t) || (n.lastT && r.t <= n.lastT)) continue;
                if (r.t > last) last = r.t;
                const c = cleanRow(r);
                if (c) rows.push(c);
            }
            let size = 0;
            try { size = fs.statSync(rowsFile(nodeid)).size; } catch (ex) { }
            const bytes = rows.reduce((a, r) => a + Buffer.byteLength(JSON.stringify(r)) + 1, 0);
            if (size + bytes > MAX_NODE_BYTES) return cb('Podaci ovog računala na serveru dosegli su ograničenje od ' + Math.round(MAX_NODE_BYTES / 1048576) + ' MB. Nove podatke ne preuzimam dok se stari ne obrišu (nakon ' + KEEP_DAYS + ' dana ili s „Obriši“).');
            try { appendRows(nodeid, rows); } catch (ex) { return cb('Ne mogu spremiti podatke na server: ' + ex.message); }
            n.count = (n.count || 0) + rows.length;
            const advanced = last !== (n.lastT || '');
            n.lastT = last;
            n.fetched = Date.now();
            if (out.status.more && advanced && (round < 200)) { save(); fetchResults(nodeid, round + 1, cb); return; }
            // the end of the period: the computer reports it itself at its last run (at most one interval after it)
            const now = Date.now();
            if ((n.stopped != null) || (n.remote && n.remote.state && n.remote.state.finished) || (now > n.until + FINAL_AFTER)) n.final = true;
            save();
            cb(null);
        });
        return err;
    }

    // The last copy, then the task off, the DNS log as it was and the data deleted on the computer: the computer deletes
    // it only if it has nothing the server has not copied (then copied again, at most 3 times). cb(err, out)
    function finishOnPc(nodeid, tries, cb) {
        const n = state.nodes[nodeid];
        return fetchResults(nodeid, 0, function (e) {
            if (e) return cb(e);
            const e2 = run(nodeid, { action: 'stop', deleteData: true, copiedUntil: n.lastT || '' }, function (e3, out) {
                if (out) applyStatus(n, out.status);
                if (e3) return cb(e3, out);
                if (out.status.notCopied && (tries < 3)) { const e4 = finishOnPc(nodeid, tries + 1, cb); if (e4) cb(e4); return; }
                if (out.status.deleted) n.cleaned = Date.now();
                else out.status.warnings = (out.status.warnings || []).concat(['Na računalu su ostali podaci koje server još nije preuzeo; obrisat će se pri sljedećem pokušaju.']);
                cb(null, out);
            });
            if (e2) cb(e2);
        });
    }
    // After the last copy of a period: nothing stays on the computer
    function afterFinal(nodeid) {
        const n = state.nodes[nodeid];
        if ((n == null) || !n.final || n.cleaned || n.deleting || (n.op && n.op.status === 'running') || n.queue.some((q) => q.action === 'cleanup')) return;
        startOp(nodeid, { action: 'cleanup' }, true);
    }

    // op: { action: 'setup'|'results'|'stop'|'cleanup'|'delete' }. Returns null, or an error string (offline and not queued...).
    function startOp(nodeid, op, queueIfOffline) {
        const n = state.nodes[nodeid];
        if (n == null) return 'Računalo nije na popisu.';
        if (n.op && n.op.status === 'running') return 'Na računalu je u tijeku: ' + n.op.label.toLowerCase() + '.';
        if (ws().wsagents[nodeid] == null) {
            if (!queueIfOffline) return 'Računalo je offline.';
            n.queue = n.queue.filter((q) => (q.action !== op.action) && !((op.action === 'stop' || op.action === 'delete') && (q.action === 'setup')));
            n.queue.push(op);
            setOp(n, op.action, 'queued', 'Računalo je offline – izvršit će se kad se spoji.');
            return null;
        }
        const finish = function (e, warnings) {
            if (e) { setOp(n, op.action, 'error', e); return; }
            setOp(n, op.action, 'done', null, warnings || []);
        };
        let err = null;
        switch (op.action) {
            case 'setup':
                err = run(nodeid, { action: 'setup', from: iso(n.from), until: iso(n.until), interval: n.interval, dns: !!n.dns }, function (e, out) {
                    if (out) applyStatus(n, out.status);
                    if (!e) { n.started = Date.now(); n.fetched = Date.now(); }
                    finish(e, out && out.status && out.status.warnings);
                });
                break;
            case 'results':
                err = fetchResults(nodeid, 0, function (e) { finish(e); if (!e) setImmediate(afterFinal, nodeid); });
                break;
            case 'stop':
                // what the computer has collected first, then the task off, the DNS log as it was and its data deleted
                err = finishOnPc(nodeid, 0, function (e, out) {
                    if (!e) { n.stopped = n.stopped || Date.now(); n.final = true; if (n.until > Date.now()) n.until = Date.now(); }
                    finish(e, out && out.status && out.status.warnings);
                });
                break;
            case 'cleanup':
                err = finishOnPc(nodeid, 0, function (e, out) { finish(e, out && out.status && out.status.warnings); });
                break;
            case 'delete':
                err = run(nodeid, { action: 'stop', deleteData: true }, function (e, out) {
                    if (e) { setOp(n, 'delete', 'error', e); return; }
                    delete state.nodes[nodeid];
                    save();
                    log('deleted on ' + nodeid);
                });
                break;
            default:
                return 'Nepoznata radnja.';
        }
        if (err) {
            if (queueIfOffline) { n.queue.push(op); setOp(n, op.action, 'queued', 'Računalo je offline – izvršit će se kad se spoji.'); return null; }
            return err;
        }
        setOp(n, op.action, 'running');
        return null;
    }

    // An agent came online: what was waiting for it, else a copy of the data if one is due
    wh.agentConnected = function (nodeid) {
        const n = state.nodes[nodeid];
        if (n) groupOf(nodeid);
        if ((n == null) || (n.op && n.op.status === 'running')) return;
        if (n.queue.length === 0) { tick(nodeid); return; }
        const op = n.queue.shift();
        save();
        const err = startOp(nodeid, op, false);
        if (err) { n.queue.unshift(op); save(); return; }
        if (n.queue.length > 0) {
            const t = setInterval(function () {
                const x = state.nodes[nodeid];
                if ((x == null) || (x.op && x.op.status === 'running')) return;
                clearInterval(t);
                wh.agentConnected(nodeid);
            }, 2000);
        }
    };

    // Copies the data of one computer if it is due (every "interval" minutes, and once after the end of the period)
    function due(n, now) {
        if (n.final || (n.started == null) || n.deleting) return false;
        if (n.queue.length > 0) return false;
        if (n.op && (n.op.status === 'running')) return false;
        const every = (n.interval || 15) * 60000;
        if (now > n.until) return (now - (n.fetched || 0) >= Math.min(every, 15 * 60000)) && (now > n.until + 2 * 60000);
        return now - (n.fetched || 0) >= every;
    }
    function tick(nodeid) {
        const n = state.nodes[nodeid];
        if ((n == null) || (ws().wsagents[nodeid] == null) || !due(n, Date.now())) return;
        startOp(nodeid, { action: 'results' }, false);
    }
    wh.tick = function () { for (const id of Object.keys(state.nodes)) tick(id); };

    // ---------------------------------------------------------------- requests from the page

    function windowsNodes(user, cb) {
        ms.db.GetAllTypeNoTypeField('node', userDomain(user), function (err, nodes) {
            if (err) return cb([]);
            const list = [];
            for (const node of (nodes || [])) {
                const m = ws().meshes[node.meshid];
                if ((m == null) || m.deleted || (m.mtype !== 2)) continue;
                const win = /windows/i.test(node.osdesc || '') || (node.agent && [1, 2, 3, 4, 21, 22, 34].indexOf(node.agent.id) >= 0);
                if (!win) continue;
                if (!canRun(ws().GetNodeRights(user, node.meshid, node._id))) continue;
                const n = state.nodes[node._id];
                list.push({ id: node._id, name: node.name, meshid: node.meshid, mesh: m.name, online: ws().wsagents[node._id] != null, active: !!(n && !n.final && (n.until > Date.now())) });
            }
            list.sort((a, b) => (a.mesh + '\u0000' + a.name).localeCompare(b.mesh + '\u0000' + b.name, 'hr', { sensitivity: 'base' }));
            cb(list);
        });
    }

    function start(user, nodeids, period, cb) {
        ms.db.GetAllTypeNoTypeField('node', userDomain(user), function (err, nodes) {
            if (err) return cb('Greška baze: ' + err);
            const byId = {};
            for (const node of (nodes || [])) byId[node._id] = node;
            const res = { started: 0, queued: 0, errors: [] };
            for (const id of nodeids) {
                const node = byId[id];
                if (node == null) { res.errors.push(id + ': nije pronađeno'); continue; }
                if (!canRun(ws().GetNodeRights(user, node.meshid, node._id))) { res.errors.push(node.name + ': nemate pravo pokretanja naredbi'); continue; }
                const old = state.nodes[id];
                if (old && old.deleting) { res.errors.push(node.name + ': čeka se brisanje podataka na računalu'); continue; }
                if (old && old.op && old.op.status === 'running') { res.errors.push(node.name + ': na računalu je u tijeku ' + old.op.label.toLowerCase()); continue; }
                const n = nodeEntry(id, node);
                Object.assign(n, { from: period.from, until: period.until, interval: period.interval, dns: period.dns, by: user.name, created: Date.now(), final: false, stopped: null, started: null, cleaned: null });
                const e = startOp(id, { action: 'setup' }, true);
                if (e) res.errors.push(node.name + ': ' + e);
                else if (n.op.status === 'queued') res.queued++;
                else res.started++;
                plugin.audit(user, node, 'praćenje web stranica pokrenuto, ' + new Date(period.from).toLocaleString('hr-HR') + ' – ' + new Date(period.until).toLocaleString('hr-HR') + (period.dns ? ', s DNS upitima' : ''));
            }
            save();
            cb(null, res);
        });
    }

    // Only the computers of the user's own domain on which the user may run commands (a site administrator does not
    // have rights on every device group). The group is the agent's own when it is online (the device may have moved).
    function mine(user, id) {
        const n = state.nodes[id];
        if ((n == null) || (domainOf(id) !== userDomain(user))) return false;
        groupOf(id);
        return canRun(ws().GetNodeRights(user, n.meshid, id));
    }
    function groupOf(id) {
        const n = state.nodes[id], a = ws().wsagents[id];
        if (n && a && (typeof a.dbMeshKey === 'string') && (a.dbMeshKey !== n.meshid)) {
            n.meshid = a.dbMeshKey;
            const m = ws().meshes[n.meshid];
            if (m) n.mesh = m.name;
            save();
        }
    }

    function summary(id) {
        const n = state.nodes[id], now = Date.now();
        let status;
        if (n.deleting) status = 'deleting';
        else if (n.op && (n.op.action === 'setup') && (n.op.status === 'queued')) status = 'waiting';
        else if (n.op && (n.op.action === 'setup') && (n.op.status === 'error') && (n.started == null)) status = 'error';
        else if (n.final || (n.stopped != null)) status = 'done';
        else if (now < n.from) status = 'planned';
        else if (now < n.until) status = 'active';
        else status = 'ending';     // the period is over, the last copy is still to come
        const rs = (n.remote && n.remote.state) || {};
        return {
            id: id, name: n.name, mesh: n.mesh, online: ws().wsagents[id] != null, status: status,
            from: n.from, until: n.until, interval: n.interval, dns: !!n.dns, by: n.by || '', created: n.created || null, stopped: n.stopped || null,
            fetched: n.fetched || null, cleaned: n.cleaned || null, count: n.count || 0, remoteCount: n.remote ? n.remote.count : null, op: n.op || null, queue: n.queue.map((q) => q.action),
            task: n.task || null, lastRun: rs.lastRun || null, lastError: rs.lastError || null, sources: Array.isArray(rs.sources) ? rs.sources : [], dnsOn: !!rs.dnsOn
        };
    }

    // The rows of the chosen computers, with the filters of the page
    function query(user, q) {
        const ids = (q.ids === 'all' || !q.ids) ? Object.keys(state.nodes).filter((id) => mine(user, id)) : String(q.ids).split(',').filter((id) => mine(user, id));
        const from = q.from ? Date.parse(q.from) : -Infinity, to = q.to ? Date.parse(q.to) : Infinity;
        const words = String(q.q || '').toLowerCase().split(/\s+/).filter((w) => w);
        const who = String(q.user || ''), br = String(q.br || ''), dom = domainKey(q.domain || '');
        const out = { ids: ids, nodes: ids.map((id) => state.nodes[id].name || id), visits: [], dns: [], users: {}, browsers: {} };
        ids.forEach(function (id, k) {
            for (const r of readRows(id)) {
                const t = rowTime(r);
                if (!(t >= from && t <= to)) continue;
                if (r.type === 'visit') {
                    out.users[r.user || ''] = 1; out.browsers[r.br || ''] = 1;
                    if (who && (r.user !== who)) continue;
                    if (br && (br !== 'dns') && (r.br !== br)) continue;
                    if (br === 'dns') continue;
                    const d = hostOf(r.url);
                    if (dom && (d !== dom) && !d.endsWith('.' + dom)) continue;
                    const text = (String(r.url || '') + ' ' + String(r.title || '')).toLowerCase();
                    if (!words.every((w) => text.indexOf(w) >= 0)) continue;
                    out.visits.push({ t: t, k: k, user: r.user || '', br: r.br || '', prof: r.prof || '', url: String(r.url || ''), title: String(r.title || ''), d: d });
                } else if (r.type === 'dns') {
                    if (who || (br && br !== 'dns')) continue;
                    const d = domainKey(r.d);
                    if (dom && (d !== dom) && !d.endsWith('.' + dom)) continue;
                    if (!words.every((w) => d.indexOf(w) >= 0 || String(r.proc || '').toLowerCase().indexOf(w) >= 0)) continue;
                    out.dns.push({ t: t, first: Date.parse(r.from || r.t), k: k, d: d, n: num(r.n) || 1, proc: String(r.proc || '') });
                }
            }
        });
        out.visits.sort((a, b) => b.t - a.t);
        out.dns.sort((a, b) => b.t - a.t);
        out.users = Object.keys(out.users).filter((u) => u).sort((a, b) => a.localeCompare(b, 'hr', { sensitivity: 'base' }));
        out.browsers = Object.keys(out.browsers).filter((b) => b).sort();
        return out;
    }
    // visits and DNS queries per domain, most first
    function domains(res) {
        const m = {};
        const get = (d) => m[d] || (m[d] = { d: d, visits: 0, dns: 0, nodes: {}, users: {}, first: Infinity, last: 0 });
        for (const v of res.visits) { const x = get(v.d); x.visits++; x.nodes[v.k] = 1; if (v.user) x.users[v.user] = 1; x.first = Math.min(x.first, v.t); x.last = Math.max(x.last, v.t); }
        for (const r of res.dns) { const x = get(r.d); x.dns += r.n; x.nodes[r.k] = 1; x.first = Math.min(x.first, r.first || r.t); x.last = Math.max(x.last, r.t); }
        return Object.keys(m).map((d) => {
            const x = m[d];
            return { d: d, visits: x.visits, dns: x.dns, nodes: Object.keys(x.nodes).map(Number), users: Object.keys(x.users), first: x.first, last: x.last };
        }).sort((a, b) => (b.visits - a.visits) || (b.dns - a.dns) || a.d.localeCompare(b.d));
    }

    function auditView(user, ids, what, always) {
        const now = Date.now();
        for (const id of ids) {
            const key = user._id + '|' + id + '|' + what;
            if (!always && audited[key] && (now - audited[key] < AUDIT_EVERY)) continue;
            audited[key] = now;
            const n = state.nodes[id];
            plugin.audit(user, { _id: id, meshid: n.meshid, domain: domainOf(id) }, what);
        }
    }

    const VISIT_HEADER = ['Vrijeme', 'Računalo', 'Grupa', 'Korisnik', 'Preglednik', 'Profil', 'Domena', 'Naslov', 'Adresa (URL)'];
    const DOMAIN_HEADER = ['Domena', 'Posjeta (povijest preglednika)', 'DNS upita', 'Računala', 'Korisnici', 'Prvi put', 'Zadnji put'];
    const DNS_HEADER = ['Zadnji upit', 'Prvi upit', 'Računalo', 'Grupa', 'Domena', 'Broj upita', 'Program'];
    function when(t) { return Number.isFinite(t) ? new Date(t).toLocaleString('hr-HR') : ''; }
    function csv(kind, res) {
        const { toCsv } = require('./csv.js');
        const meshOf = (k) => state.nodes[res.ids[k]].mesh || '';
        if (kind === 'domains') return toCsv(DOMAIN_HEADER, domains(res).map((x) => [x.d, x.visits, x.dns, x.nodes.map((k) => res.nodes[k]).join(', '), x.users.join(', '), when(x.first), when(x.last)]));
        if (kind === 'dns') return toCsv(DNS_HEADER, res.dns.map((r) => [when(r.t), when(r.first), res.nodes[r.k], meshOf(r.k), r.d, r.n, r.proc]));
        return toCsv(VISIT_HEADER, res.visits.map((v) => [when(v.t), res.nodes[v.k], meshOf(v.k), v.user, BROWSERS[v.br] || v.br, v.prof, v.d, v.title, v.url]));
    }

    function json(res, o, code) { res.status(code || 200); res.set('Content-Type', 'application/json; charset=utf-8'); res.set('Cache-Control', 'no-store'); res.send(JSON.stringify(o)); }

    // GET pluginadmin.ashx?pin=meshmasterweb: the page; &api=...: the data
    wh.handleGet = function (req, res, user) {
        if (!isSiteAdmin(user)) { res.sendStatus(401); return; }
        const q = req.query || {};
        switch (q.api) {
            case undefined: case '':
                res.set('Content-Type', 'text/html; charset=utf-8');
                res.set('Cache-Control', 'no-store');
                res.send(fs.readFileSync(path.join(__dirname, '..', 'views', 'webhistory.html'), 'utf8'));
                return;
            case 'list':
                return json(res, { now: Date.now(), keepDays: KEEP_DAYS, maxDays: MAX_DAYS, maxPastDays: MAX_PAST_DAYS, intervals: INTERVALS, nodes: Object.keys(state.nodes).filter((id) => mine(user, id)).map(summary) });
            case 'nodes':
                return windowsNodes(user, function (list) { json(res, { nodes: list }); });
            case 'data': {
                const r = query(user, q);
                auditView(user, r.ids, 'pregled posjećenih web stranica', false);
                const kind = (q.kind === 'domains' || q.kind === 'dns') ? q.kind : 'visits';
                const o = { nodes: r.nodes, users: r.users, browsers: r.browsers, totalVisits: r.visits.length, totalDns: r.dns.length };
                if (kind === 'domains') { const d = domains(r); o.total = d.length; o.domains = d.slice(0, SHOW_ROWS); }
                else if (kind === 'dns') { o.total = r.dns.length; o.dns = r.dns.slice(0, SHOW_ROWS); }
                else { o.total = r.visits.length; o.visits = r.visits.slice(0, SHOW_ROWS); }
                o.shown = SHOW_ROWS;
                return json(res, o);
            }
            case 'csv': {
                const kind = (q.kind === 'domains' || q.kind === 'dns') ? q.kind : 'visits';
                const r = query(user, q);
                auditView(user, r.ids, 'preuzet CSV posjećenih web stranica', true);
                const who = (r.ids.length === 1) ? String(r.nodes[0] || 'racunalo').replace(/[^\w\-]+/g, '_') : 'racunala';
                res.set('Content-Type', 'text/csv; charset=utf-8');
                res.set('Content-Disposition', 'attachment; filename="web-' + { visits: 'posjete', domains: 'domene', dns: 'dns' }[kind] + '-' + who + '-' + new Date().toISOString().substring(0, 10) + '.csv"');
                res.set('Cache-Control', 'no-store');
                res.send(csv(kind, r));
                return;
            }
            default:
                return json(res, { error: 'Nepoznat zahtjev.' }, 400);
        }
    };

    // POST pluginadmin.ashx?pin=meshmasterweb (form fields)
    wh.handlePost = function (req, res, user) {
        if (!isSiteAdmin(user)) { res.sendStatus(401); return; }
        if (req.headers['x-meshmasterweb'] !== '1') { res.sendStatus(403); return; }
        const p = req.body || {};
        switch (p.api) {
            case 'start': {
                const ids = String(p.nodeids || '').split(',').filter((x) => x);
                if (ids.length === 0) return json(res, { error: 'Odaberite barem jedno računalo.' }, 400);
                const period = cleanPeriod(p, Date.now());
                if (period.error) return json(res, { error: period.error }, 400);
                return start(user, ids, period, function (err, r) { if (err) json(res, { error: err }, 500); else json(res, r); });
            }
            case 'refresh': case 'stop': case 'delete': {
                const id = String(p.id || '');
                if (!mine(user, id)) return json(res, { error: 'Računalo nije na popisu.' }, 404);
                const n = state.nodes[id];
                if (n.op && n.op.status === 'running') return json(res, { error: 'Na računalu je u tijeku: ' + n.op.label.toLowerCase() + '. Pokušajte za minutu.' }, 409);
                let e;
                if (p.api === 'refresh') e = startOp(id, { action: 'results' }, false);
                else if (p.api === 'stop') {
                    if (n.final) return json(res, { error: 'Praćenje je već završeno.' }, 400);
                    e = startOp(id, { action: 'stop' }, true);
                } else {
                    // the data on the server now; on the computer (folder, task) when it is online
                    deleteRows(id);
                    n.count = 0; n.lastT = ''; n.deleting = true; n.final = true;
                    e = startOp(id, { action: 'delete' }, true);
                }
                const node = { _id: id, meshid: n.meshid, domain: domainOf(id) };
                if (p.api === 'stop') plugin.audit(user, node, 'praćenje web stranica zaustavljeno');
                if (p.api === 'delete') plugin.audit(user, node, 'podaci o posjećenim web stranicama obrisani');
                save();
                if (e) return json(res, { error: e }, 409);
                return json(res, { ok: true, node: state.nodes[id] ? summary(id) : null });
            }
            default:
                return json(res, { error: 'Nepoznat zahtjev.' }, 400);
        }
    };

    load();
    wh.prune();
    const timers = [setInterval(wh.tick, 60000), setInterval(wh.prune, 6 * 3600000)];
    for (const t of timers) if (t.unref) t.unref();
    wh.stop = function () { for (const t of timers) clearInterval(t); wh.flush(); };

    wh._internal = { cleanRow, parseOutput, hostOf, domainKey, cleanPeriod, state: () => state, rowsFile, readRows, query, domains, due, summary };
    return wh;
};
