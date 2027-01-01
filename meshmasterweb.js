/**
 * Mesh Master - Web History - MeshCentral plugin
 *
 * Monitoring of the web pages visited on chosen Windows computers, for a chosen period: the browsers' history
 * (Chrome, Edge, Firefox, every Windows user) and, if chosen, the domains from the DNS queries of Windows.
 * Site administrators only. See lib/webhistory.js (server) and lib/agent.js (the computers).
 *
 * Flow:
 *   page     --POST pluginadmin.ashx?pin=meshmasterweb-->                  server (lib/webhistory.js)
 *   server   --{action:'plugin', plugin:'meshmasterweb', pluginaction:'runScript'}-->  agent (modules_meshcore/meshmasterweb.js)
 *   agent    --{action:'plugin', plugin:'meshmasterweb', pluginaction:'scriptResult'}-->  server
 *
 * Opened from its own item in MeshCentral's left menu, in the plugin panel (43).
 * It can be installed next to other plugins: its own ids and its own session keys.
 */
"use strict";

const crypto = require('crypto');

const SITERIGHT_ADMIN = 0xFFFFFFFF;

module.exports.meshmasterweb = function (parent) {
    const obj = {};
    obj.parent = parent;                 // pluginHandler
    obj.meshServer = parent.parent;      // MeshCentral server
    obj.pending = {};                    // reqId -> { nodeid, done, timer }

    // Functions sent to the browser (serialized with toString(), so nothing from this file's scope)
    obj.exports = ['onWebUIStartupEnd', 'openMain', 'restore', 'goPageEnd'];

    function log(msg) { try { obj.meshServer.debug('plugins', 'meshmasterweb: ' + msg); } catch (ex) { } }

    function getHistory() {
        if (obj.history == null) obj.history = require('./lib/webhistory.js')(obj);
        return obj.history;
    }

    obj.server_startup = function () { getHistory(); };

    /**
     * Sends a script to an online agent. done(result) is called exactly once with
     * { status: 'done', platform, exitCode, stdout, stderr } or { status: 'error', error }.
     * Returns null on success or an error string (agent offline...).
     */
    obj.dispatch = function (nodeid, scripts, timeout, done) {
        const agent = obj.meshServer.webserver.wsagents[nodeid];
        if (agent == null) return 'Agent nije spojen (računalo je offline).';
        const reqId = crypto.randomBytes(12).toString('hex');
        obj.pending[reqId] = {
            nodeid: nodeid, done: done,
            timer: setTimeout(function () {
                if (obj.pending[reqId] == null) return;
                delete obj.pending[reqId];
                done({ status: 'error', error: 'Računalo nije odgovorilo. Ako je plugin tek instaliran, ponovno pokrenite MeshCentral server kako bi agenti dobili novi core.' });
            }, (timeout + 20) * 1000)
        };
        try {
            agent.send(JSON.stringify({ action: 'plugin', plugin: 'meshmasterweb', pluginaction: 'runScript', reqId: reqId, timeout: timeout, scripts: scripts }));
        } catch (ex) {
            clearTimeout(obj.pending[reqId].timer);
            delete obj.pending[reqId];
            return 'Slanje agentu nije uspjelo: ' + ex;
        }
        return null;
    };

    function handleAgentResult(command, agent) {
        const p = obj.pending[command.reqId];
        if (p == null) return;
        // Only the agent we asked may answer.
        if ((agent == null) || (agent.dbNodeKey !== p.nodeid)) { log('result for ' + command.reqId + ' from the wrong agent'); return; }
        clearTimeout(p.timer);
        delete obj.pending[command.reqId];
        const r = { platform: command.platform, exitCode: command.exitCode, durationMs: command.durationMs, stdout: command.stdout || '', stderr: command.stderr || '' };
        if (command.error) { r.status = 'error'; r.error = String(command.error); } else r.status = 'done';
        p.done(r);
    }

    // Device event (as "Run commands"), so the device's history shows who started, stopped or looked at the data
    obj.audit = function (user, node, msg) {
        try {
            obj.meshServer.DispatchEvent(['*', node.meshid, node._id, user._id], obj, { etype: 'node', userid: user._id, username: user.name, nodeid: node._id, domain: node.domain, action: 'runcommands', msg: 'Mesh Master - Web History: ' + msg });
        } catch (ex) { }
    };

    obj.serveraction = function (command, myparent) {
        if (command.pluginaction === 'scriptResult') handleAgentResult(command, myparent);
    };

    // An agent finished starting its core: what was waiting for it
    obj.hook_agentCoreIsStable = function (agent) {
        if (agent && agent.dbNodeKey) getHistory().agentConnected(agent.dbNodeKey);
    };

    // pluginadmin.ashx?pin=meshmasterweb: the page and its data, site administrators only (lib/webhistory.js)
    obj.handleAdminReq = function (req, res, user) {
        if ((user == null) || (user.siteadmin !== SITERIGHT_ADMIN)) { res.sendStatus(401); return; }
        getHistory().handleGet(req, res, user);
    };
    obj.handleAdminPostReq = function (req, res, user) {
        if ((user == null) || (user.siteadmin !== SITERIGHT_ADMIN)) { res.sendStatus(401); return; }
        getHistory().handlePost(req, res, user);
    };

    // ------------------------------------------------------------------ browser
    // Everything below runs in the MeshCentral web UI (default.handlebars).

    // "Web pages" item in MeshCentral's left menu, for site administrators only. Both web UIs have #page_leftbar:
    // the newer one (default3) a <nav> of Font Awesome links, the classic one 74px image tiles.
    obj.onWebUIStartupEnd = function () {
        var bar = document.getElementById('page_leftbar');
        if ((bar == null) || (document.getElementById('LeftMenuMeshMasterWeb') != null)) return;
        var nav = bar.querySelector('nav');
        // some space between MeshCentral's own menu and the plugin items (another plugin may already have added one)
        var sep = null;
        if ((document.getElementById('LeftMenuMeshMasterSep') == null) && (document.getElementById('LeftMenuMeshMasterSerialsSep') == null)) {
            sep = document.createElement('div');
            sep.id = 'LeftMenuMeshMasterWebSep';
            sep.setAttribute('style', 'height:24px');
        }
        var item;
        if (nav != null) {
            item = document.createElement('a');
            item.className = 'nav-link text-center text-white';
            item.href = '#';
            item.innerHTML = '<i class="fa-solid fa-globe me-2"></i>';
            if (sep) nav.appendChild(sep);
            nav.appendChild(item);
        } else {
            // Classic UI: no Font Awesome there, so a globe as inline SVG on the white tile
            item = document.createElement('div');
            item.className = 'lbbutton';
            item.innerHTML = '<div class="lbtg" style="display:flex;align-items:center;justify-content:center"><svg viewBox="0 0 24 24" width="40" height="40" fill="none" stroke="#1b4b9a" stroke-width="1.6"><circle cx="12" cy="12" r="10"/><path d="M2 12h20M12 2c2.8 2.9 4.2 6.2 4.2 10S14.8 19.1 12 22c-2.8-2.9-4.2-6.2-4.2-10S9.2 4.9 12 2z"/></svg></div>';
            if (sep) bar.appendChild(sep);
            bar.appendChild(item);
        }
        // only for site administrators: MeshCentral gets the user's rights after this hook, so hidden until then
        var parts = [item, sep].filter(function (e) { return e; });
        parts.forEach(function (e) { e.style.display = 'none'; });
        var checks = 0;
        var who = setInterval(function () {
            var u = (typeof userinfo != 'undefined') ? userinfo : null;
            if ((u == null) && (++checks < 240)) return;
            clearInterval(who);
            if (u && (u.siteadmin == 0xFFFFFFFF)) parts.forEach(function (e) { e.style.display = ''; });
            else parts.forEach(function (e) { e.remove(); });
        }, 250);
        item.id = 'LeftMenuMeshMasterWeb';
        item.title = 'Posjećene web stranice';
        item.tabIndex = 0;
        item.onclick = function (e) { if (e) e.preventDefault(); pluginHandler.meshmasterweb.openMain(); return false; };
        item.onkeypress = function (e) { if (e.key == 'Enter') pluginHandler.meshmasterweb.openMain(); };
        // Another plugin opening its page while panel 43 is shown changes the panel's address
        // without a page change hook: then this item is no longer the selected one
        var frame = document.getElementById('p43iframe');
        if (frame && (typeof MutationObserver != 'undefined')) {
            new MutationObserver(function () {
                var src = frame.getAttribute('src') || '';
                if ((src != '') && !/pin=(m|%6D)eshmasterweb(&|$)/i.test(src) && (typeof xxcurrentView != 'undefined') && (xxcurrentView == 43)) pluginHandler.meshmasterweb.goPageEnd(43);
            }).observe(frame, { attributes: true, attributeFilter: ['src'] });
        }
        // Page reload while the page was open: besides goPageEnd, watch for the empty plugin panel
        // for a while, in case MeshCentral shows it without reporting the page change to the plugin.
        var tries = 0;
        var timer = setInterval(function () {
            tries++;
            var view = (typeof xxcurrentView != 'undefined') ? xxcurrentView : -1;
            if (pluginHandler.meshmasterweb.restore() || (tries > 60) || ((view != -1) && (view != 43))) clearInterval(timer);
        }, 500);
    };

    // Panel 43 shown with an empty iframe (MeshCentral keeps ?viewmode=43 in the URL, so a reload shows
    // it empty): if the page was open in this browser tab, open it again the same way. True if done.
    obj.restore = function () {
        var frame = document.getElementById('p43iframe');
        if ((frame == null) || ((frame.getAttribute('src') || '') != '')) return false;
        if ((typeof xxcurrentView != 'undefined') && (xxcurrentView != 43)) return false;
        var mode = null;
        try { mode = window.sessionStorage.getItem('meshmasterwebMode'); } catch (ex) { }
        if (mode == 'menu') { pluginHandler.meshmasterweb.openMain(); return true; }
        if ((mode == 'list') && (typeof goPlugin == 'function')) { goPlugin('meshmasterweb', 'Mesh Master - Web History'); return true; }
        return false;
    };

    // Opens the page in MeshCentral's plugin panel (43).
    // "%6D" is "m": the address the server reads is pin=meshmasterweb, but that text is not in it literally,
    // so a plugin that looks for a similar name in the panel's address does not take the panel for its own.
    obj.openMain = function () {
        var url = '/pluginadmin.ashx?pin=%6Deshmasterweb';
        var frame = document.getElementById('p43iframe');
        if ((frame == null) || (typeof go != 'function')) { window.open(url); return; }
        var shown = (typeof xxcurrentView != 'undefined') && (xxcurrentView == 43);
        window.meshmasterWebPanel = true;
        window.meshmasterPanel = false;          // the other plugins' panel flags: their page is no longer shown
        window.meshmasterSerialsPanel = false;
        document.getElementById('p43title').innerHTML = 'Posjećene web stranice';
        frame.src = url;
        go(43);
        // go() does not report the page change when panel 43 is already shown (e.g. another plugin's page,
        // or after a reload): tell every plugin, so the one whose page was shown also sees that it is gone
        if (shown && (typeof pluginHandler.callHook == 'function')) pluginHandler.callHook('goPageEnd', 43);
        else pluginHandler.meshmasterweb.goPageEnd(43);
    };

    // After every page change: opened from the left menu, panel 43 is this page (own menu item highlighted,
    // no "My Server Plugins" title, server sub-menu or back button); otherwise MeshCentral's own.
    obj.goPageEnd = function (x) {
        var item = document.getElementById('LeftMenuMeshMasterWeb');
        var frame = document.getElementById('p43iframe');
        var bar = document.getElementById('page_leftbar');
        var src = (frame && frame.getAttribute('src')) || '';
        var mine = /pin=(m|%6D)eshmasterweb(&|$)/i.test(src);
        var store = null;
        try { store = window.sessionStorage; } catch (ex) { }
        if ((x == 43) && (src == '') && store) {
            var mode = store.getItem('meshmasterwebMode');
            if ((mode == 'menu') || (mode == 'list')) { setTimeout(function () { pluginHandler.meshmasterweb.restore(); }, 0); return; }
        }
        if ((x != 43) || !mine) window.meshmasterWebPanel = false;
        var ours = (x == 43) && mine && (window.meshmasterWebPanel === true);
        var other = (window.meshmasterPanel === true) || (window.meshmasterSerialsPanel === true);      // another plugin's page from its menu item
        // the title and back button are shared with MeshCentral and other plugins: only touched while ours is shown
        var h1 = document.querySelector('#p43 h1');
        if (h1 && h1.firstChild && (h1.firstChild.nodeType == 3)) {
            if (window.meshmasterWebH1 == null) window.meshmasterWebH1 = h1.firstChild.nodeValue;
            if (ours) h1.firstChild.nodeValue = '';
            else if (window.meshmasterWebHid && !other) h1.firstChild.nodeValue = window.meshmasterWebH1;
        }
        // in the newer UI the title looks like the one of My Devices, which is not a heading: without what themes give to headings
        if (h1 && bar && bar.querySelector('nav') && (ours || (window.meshmasterWebHid && !other))) {
            ['fs-4', 'fw-bold'].forEach(function (c) { if (ours) h1.classList.add(c); else h1.classList.remove(c); });
            h1.style.cssText = ours ? 'margin:0;background:none;font-family:inherit;line-height:inherit;letter-spacing:inherit;text-transform:inherit;text-shadow:inherit' : '';
        }
        var back = document.getElementById('p43BackButton');
        if (back) { if (ours) back.style.display = 'none'; else if (window.meshmasterWebHid && !other) back.style.display = ''; }
        var hide = function () {
            if (h1 && h1.firstChild && (h1.firstChild.nodeType == 3)) h1.firstChild.nodeValue = '';
            if (h1 && bar && bar.querySelector('nav')) {
                h1.classList.add('fs-4'); h1.classList.add('fw-bold');
                h1.style.cssText = 'margin:0;background:none;font-family:inherit;line-height:inherit;letter-spacing:inherit;text-transform:inherit;text-shadow:inherit';
            }
            if (back) back.style.display = 'none';
            var sub = document.getElementById('ServerSubMenuSpan');
            if (sub) sub.style.display = 'none';
            // the newer UI marks the selected item also with "active" (Bootstrap): off the other items too
            var others = document.querySelectorAll('#page_leftbar .lbbuttonsel, #page_leftbar .lbbuttonsel2, #page_leftbar .active');
            for (var i = 0; i < others.length; i++) if (others[i] !== item) { others[i].classList.remove('lbbuttonsel'); others[i].classList.remove('lbbuttonsel2'); others[i].classList.remove('active'); }
        };
        // again after the other plugins' page-change hooks (one may put its title back on a panel that is not its own)
        if (ours) { hide(); setTimeout(function () { if (window.meshmasterWebHid) hide(); }, 0); }
        window.meshmasterWebHid = ours;
        if (store) {
            try {
                if ((x == 43) && mine) store.setItem('meshmasterwebMode', ours ? 'menu' : 'list');
                else if ((x == 43) && (src != '')) store.removeItem('meshmasterwebMode'); // another plugin's page
            } catch (ex) { }
        }
        if (item) {
            item.classList.remove('lbbuttonsel'); item.classList.remove('lbbuttonsel2'); item.classList.remove('active');
            if (ours) { item.classList.add('lbbuttonsel'); item.classList.add('active'); }
        }
    };

    return obj;
};
