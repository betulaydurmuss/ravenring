// ravenring panel: hash-routed pages over the JSON API, refreshed when
// the server says a capture changed.
import { lanes } from './lanes.js';

const $ = (sel) => document.querySelector(sel);
const page = $('#page');
const tip = $('#tip');

const state = {
  token: '',
  meta: null,
  captures: [],
  cid: sessionStorage.getItem('ravenring.capture') || '',
  view: null,
  viewKey: '',
  checks: null,
  findUI: { level: '', code: '', open: new Set() },
  nbUI: { q: '', scope: '' },
  checkText: '',
  checkResult: null,
};

// --- small DOM helper; text is always set as text ---------------------
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k === 'style') {
      // Through the CSSOM: the page's CSP refuses style attributes.
      for (const decl of v.split(';')) {
        const i = decl.indexOf(':');
        if (i > 0) el.style.setProperty(decl.slice(0, i).trim(), decl.slice(i + 1).trim());
      }
    }
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const k of kids.flat(Infinity)) {
    if (k == null || k === false) continue;
    el.append(k instanceof Node ? k : String(k));
  }
  return el;
}

// --- API ---------------------------------------------------------------
function withToken(path) {
  if (!state.token) return path;
  return path + (path.includes('?') ? '&' : '?') + 'token=' + encodeURIComponent(state.token);
}

class Unauthorized extends Error {}

async function api(path, opts) {
  const res = await fetch(withToken(path), { cache: 'no-store', ...(opts || {}) });
  if (res.status === 401) throw new Unauthorized();
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(body.error || res.statusText);
  return body;
}

function current() {
  return state.captures.find((c) => c.id === state.cid) || null;
}

async function view() {
  const c = current();
  if (!c) return null;
  const key = c.id + ':' + c.version;
  if (state.view && state.viewKey === key) return state.view;
  state.view = await api(`/api/captures/${c.id}`);
  state.viewKey = key;
  return state.view;
}

async function checks() {
  if (!state.checks) state.checks = await api('/api/checks');
  return state.checks;
}

const checkFor = (code) => (state.checks || []).find((c) => c.code === code) || { code, level: 'warn', title: code, why: '', fix: '' };
const levelOf = (code) => checkFor(code).level;

// --- formatting ----------------------------------------------------------
const num = (n) => Number(n || 0).toLocaleString('en');
const INFINITY = 4294967295;

function fmtDur(ms) {
  if (!(ms > 0)) return '0 s';
  const s = ms / 1000;
  if (s < 1) return `${Math.round(ms)} ms`;
  if (s < 60) return `${s.toFixed(1)} s`;
  if (s < 3600) return `${Math.floor(s / 60)} min ${Math.round(s % 60)} s`;
  if (s < 172800) return `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`;
  return `${Math.floor(s / 86400)} d ${Math.floor((s % 86400) / 3600)} h`;
}

const fmtLife = (sec) => (sec === INFINITY ? 'infinite' : sec === 0 ? '0' : fmtDur(sec * 1000));
const clock = (iso) => (iso ? new Date(iso).toISOString().slice(11, 19) : '–');
const plural = (n, noun) => `${num(n)} ${noun}${n === 1 ? '' : noun.endsWith('x') ? 'es' : 's'}`;

function since(iso) {
  const c = current();
  if (!c || !c.stats.start) return clock(iso);
  return '+' + fmtDur(Date.parse(iso) - Date.parse(c.stats.start)).replace(' min ', 'm ').replace(' s', 's');
}

function showTip(e, ...lines) {
  tip.replaceChildren(...lines);
  tip.hidden = false;
  const pad = 14;
  const w = tip.offsetWidth;
  const ht = tip.offsetHeight;
  let x = e.clientX + pad;
  let y = e.clientY + pad;
  if (x + w > innerWidth - 8) x = e.clientX - w - pad;
  if (y + ht > innerHeight - 8) y = e.clientY - ht - pad;
  tip.style.left = `${x}px`;
  tip.style.top = `${y}px`;
}

function hideTip() { tip.hidden = true; }

// --- pieces ----------------------------------------------------------------
function head(title, sub, ...right) {
  return h('div', { class: 'head' }, h('div', {}, h('h1', {}, title), sub ? h('p', { class: 'sub' }, sub) : null), right.length ? h('div', { class: 'head-right' }, right) : null);
}

function noCapture() {
  page.replaceChildren(head('No capture yet', 'Load one on the Captures page, or start ravenring with a file.'),
    h('p', {}, h('a', { class: 'btn', href: '#/captures' }, 'Go to Captures')));
}

const STATUS = { allowed: 'allowed', unlisted: 'not in policy', seen: 'seen' };

function status(st) {
  return h('span', { class: `status ${st}` }, STATUS[st] || st);
}

function level(lv) {
  return h('span', { class: `lv ${lv}` }, lv);
}

const mono = (t) => h('span', { class: 'mono' }, t);

function routerLink(addr) {
  return h('a', { class: 'mono', href: `#/router/${encodeURIComponent(addr)}` }, addr);
}

function neighborLink(addr) {
  return h('a', { class: 'mono', href: `#/neighbor/${encodeURIComponent(addr)}` }, addr);
}

function subjectOf(f) {
  switch (f.kind) {
    case 'router': return routerLink(f.subject);
    case 'address': return neighborLink(f.subject);
    case 'prefix': return h('a', { class: 'mono', href: '#/prefixes' }, f.subject);
    default: return mono(f.subject);
  }
}

function table(cols, rows, cls) {
  return h('div', { class: 'table-wrap' }, h('table', { class: cls || '' },
    h('thead', {}, h('tr', {}, cols.map((c) => h('th', { class: c.num ? 'num' : '' }, c.label)))),
    h('tbody', {}, rows.length ? rows : h('tr', {}, h('td', { class: 'empty', colspan: cols.length }, 'Nothing here.')))));
}

function td(content, cls) { return h('td', { class: cls || '' }, content); }

function facts(list) {
  return h('dl', { class: 'facts' }, list.filter(Boolean).map(([k, v]) => h('div', {}, h('dt', {}, k), h('dd', {}, v))));
}

function laneTip(e, r, p) {
  if (!e) return hideTip();
  const c = p.mark ? checkFor(p.mark) : null;
  showTip(e,
    h('strong', { class: 'mono' }, r.addr),
    h('div', {}, `${since(p.at)} · ${clock(p.at)}`),
    h('div', {}, `lifetime ${fmtLife(p.lifetime)} · preference ${p.pref}`),
    c ? h('div', { class: `tip-mark ${c.level}` }, c.title) : h('div', { class: 'muted' }, 'nothing wrong'));
}

function floodBands(v) {
  return v.findings.filter((f) => f.code === 'ra-flood').map((f) => ({ from: f.first, to: f.last, label: 'flood' }));
}

function legend() {
  return h('div', { class: 'legend' },
    h('span', {}, h('i', { class: 'key ok' }), 'clean advertisement'),
    h('span', {}, h('i', { class: 'key warn' }), 'raised a warning'),
    h('span', {}, h('i', { class: 'key bad' }), 'raised a serious finding'),
    h('span', {}, h('i', { class: 'key ring' }), 'lifetime 0'),
    h('span', { class: 'muted' }, 'height = router lifetime'));
}

function laneChart(v, routers, opts) {
  const c = current();
  const wrap = h('div', { class: 'lanes-wrap' });
  wrap.append(lanes({
    routers, start: c.stats.start, end: c.stats.end, levelOf, bands: floodBands(v),
    onTick: laneTip, onLane: (r) => { location.hash = `#/router/${encodeURIComponent(r.addr)}`; }, ...(opts || {}),
  }));
  return wrap;
}

// --- link (overview) --------------------------------------------------------
const VERDICT = { attack: 'Under attack', attention: 'Needs attention', clean: 'Clean' };

async function linkPage() {
  setNav('link');
  const v = await view();
  if (!v) return noCapture();
  await checks();
  const s = v.summary;
  const st = v.info.stats;
  const nd = ['RA', 'RS', 'NS', 'NA', 'Redirect'].filter((t) => st.byType[t]).map((t) => `${num(st.byType[t])} ${t}`).join(' · ');
  const verdict = h('div', { class: `verdict ${s.verdict}` },
    h('strong', {}, VERDICT[s.verdict]),
    h('span', {}, `${v.info.name} · ${fmtDur(Date.parse(st.end) - Date.parse(st.start))} · ${s.policy ? 'policy ' + s.policy : 'no policy, first router taken as the baseline'}`));
  const stats = h('div', { class: 'stats' },
    stat(s.routers, 'routers', s.policy ? `${s.allowed} allowed · ${s.unlisted} not in policy` : 'no policy'),
    stat(s.prefixes, 'prefixes', `${v.prefixes.filter((p) => p.status === 'allowed').length} allowed`),
    stat(s.neighbors, 'neighbors', `${num(st.nd)} ND messages`),
    stat(s.levels.bad, 'serious findings', `${s.levels.warn} warnings · ${s.levels.info} notes`, s.levels.bad ? 'bad' : ''),
    st.floodRAs ? stat(st.floodRAs, 'flood RAs dropped', 'kept out of the tables', 'bad') : stat(st.fragmented, 'fragmented', 'ND packets reassembled'));

  const prefixRows = v.prefixes.map((p) => h('li', {},
    h('span', { class: `dot ${p.status}${p.killed ? ' killed' : ''}` }),
    h('span', { class: 'mono' }, p.prefix),
    h('span', { class: 'muted' }, p.killed ? 'invalidated' : `valid ${fmtLife(p.valid)}`),
    h('span', { class: 'muted right' }, p.routers.join(', '))));
  const worst = v.findings.slice(0, 7).map((f) => h('li', {},
    level(f.level), h('a', { href: `#/findings?${f.code}` }, f.title), h('span', { class: 'muted right' }, f.subject)));

  page.replaceChildren(
    verdict, stats,
    h('section', {}, h('div', { class: 'section-head' }, h('h2', {}, 'Router advertisements'), legend()), laneChart(v, v.routers),
      h('p', { class: 'hint' }, 'Each lane is a router; each tick one advertisement. Click a lane for the router.')),
    h('div', { class: 'cols' },
      h('section', {}, h('h2', {}, 'Prefixes on the link'), h('ul', { class: 'plain prefixes' }, prefixRows), h('a', { class: 'more', href: '#/prefixes' }, 'All prefixes')),
      h('section', {}, h('h2', {}, 'Worst findings'), worst.length ? h('ul', { class: 'plain worst' }, worst) : h('p', { class: 'muted' }, 'None. The link looks healthy.'), h('a', { class: 'more', href: '#/findings' }, `All ${v.findings.length} findings`))));
}

function stat(n, label, sub, cls) {
  return h('div', { class: `stat ${cls || ''}` }, h('b', {}, num(n)), h('span', {}, label), h('small', {}, sub));
}

// --- routers ------------------------------------------------------------------
async function routersPage() {
  setNav('routers');
  const v = await view();
  if (!v) return noCapture();
  const rows = v.routers.map((r) => h('tr', { class: 'click', onclick: () => { location.hash = `#/router/${encodeURIComponent(r.addr)}`; } },
    td([routerLink(r.addr), r.name ? h('div', { class: 'muted small' }, r.name) : null]),
    td(status(r.status)),
    td(r.macs.map((m) => h('div', { class: 'mono small' }, m))),
    td(num(r.ras), 'num'),
    td(r.interval.samples ? fmtDur(r.interval.median / 1e6) : '–', 'num'),
    td(r.ra.routerLifetime ? fmtLife(r.ra.routerLifetime) : h('span', { class: 'warn-text' }, '0'), 'num'),
    td(r.ra.pref),
    td(r.prefixes.length ? r.prefixes.map((p) => h('div', { class: 'mono small' }, p)) : h('span', { class: 'muted' }, '–')),
    td(r.worst ? level(r.worst) : h('span', { class: 'muted' }, '–'))));
  page.replaceChildren(head('Routers', `${plural(v.routers.length, 'router')} sent advertisements. Spoofed ones count against the router they named.`),
    table([{ label: 'Router' }, { label: 'Status' }, { label: 'MAC' }, { label: 'RAs', num: true }, { label: 'Every', num: true }, { label: 'Lifetime', num: true }, { label: 'Pref' }, { label: 'Prefixes' }, { label: 'Worst' }], rows));
}

async function routerPage(addr) {
  setNav('routers');
  const v = await view();
  if (!v) return noCapture();
  await checks();
  let r;
  try {
    r = await api(`/api/captures/${state.cid}/routers/${encodeURIComponent(addr)}`);
  } catch (e) {
    if (e instanceof Unauthorized) throw e;
    page.replaceChildren(head(addr, e.message), h('a', { class: 'btn', href: '#/routers' }, 'All routers'));
    return;
  }
  const m = r.ra;
  const flags = [m.managed && 'managed', m.other && 'other', m.homeAgent && 'home agent', m.proxy && 'proxy'].filter(Boolean).join(', ') || 'none';
  const fields = [
    ['Router lifetime', fmtLife(m.routerLifetime)],
    ['Preference', m.pref],
    ['Flags', flags],
    ['Hop limit', m.curHopLimit || 'unspecified'],
    ['Reachable time', m.reachable ? `${num(m.reachable)} ms` : 'unspecified'],
    ['Retransmit timer', m.retrans ? `${num(m.retrans)} ms` : 'unspecified'],
    ['MTU', m.mtu || 'unspecified'],
    ['Source MAC option', m.slla || '–'],
    ...(m.prefixes || []).map((p) => ['Prefix', h('span', {}, mono(p.prefix), ` ${p.onLink ? 'L' : ''}${p.auto ? 'A' : ''} · valid ${fmtLife(p.valid)} · preferred ${fmtLife(p.preferred)}`)]),
    ...(m.routes || []).map((x) => ['Route', h('span', {}, mono(x.prefix), ` ${x.pref} · ${fmtLife(x.lifetime)}`)]),
    m.rdnss && m.rdnss.length ? ['DNS servers', h('span', {}, mono(m.rdnss.join(', ')), ` · ${fmtLife(m.rdnssLifetime)}`)] : null,
    m.dnssl && m.dnssl.length ? ['Search domains', `${m.dnssl.join(', ')} · ${fmtLife(m.dnsslLifetime)}`] : null,
    m.pref64 ? ['NAT64 prefix', mono(m.pref64)] : null,
    m.captive ? ['Captive portal', m.captive] : null,
  ].filter(Boolean);
  const changes = (r.changes || []).map((c) => h('li', {}, h('span', { class: 'when' }, since(c.at)), h('span', {}, h('b', {}, c.field), ' ', h('span', { class: 'mono small' }, c.from), ' → ', h('span', { class: 'mono small' }, c.to))));
  const found = r.findingList.map((f) => h('li', {}, level(f.level), h('div', {}, h('strong', {}, f.title), h('p', {}, f.text), h('small', { class: 'muted' }, `${plural(f.count, 'time')}, last ${since(f.last)}`))));
  page.replaceChildren(
    head(h('span', { class: 'mono' }, r.addr), [r.name ? r.name + ' · ' : '', STATUS[r.status], ' · ', plural(r.ras, 'advertisement')], h('a', { class: 'btn', href: '#/routers' }, 'All routers')),
    facts([
      ['MAC', r.macs.join(', ') || '–'],
      ['First', `${clock(r.first)} (${since(r.first)})`],
      ['Last', `${clock(r.last)} (${since(r.last)})`],
      ['Interval', r.interval.samples ? `${fmtDur(r.interval.median / 1e6)} median · ${fmtDur(r.interval.min / 1e6)} to ${fmtDur(r.interval.max / 1e6)}` : 'one advertisement'],
      r.spoofed ? ['Spoofed', h('span', { class: 'bad-text' }, `${plural(r.spoofed, 'advertisement')} from ${r.impostors.join(', ')}`)] : null,
      r.kills ? ['Lifetime 0', plural(r.kills, 'time')] : null,
    ]),
    h('section', {}, h('div', { class: 'section-head' }, h('h2', {}, 'Timeline'), legend()), laneChart(v, [r], { laneH: 74, onLane: null })),
    h('div', { class: 'cols' },
      h('section', {}, h('h2', {}, 'Latest advertisement'), h('table', { class: 'kv' }, h('tbody', {}, fields.map(([k, val]) => h('tr', {}, h('th', {}, k), h('td', {}, val)))))),
      h('section', {},
        h('h2', {}, 'Findings'), found.length ? h('ul', { class: 'plain found' }, found) : h('p', { class: 'muted' }, 'Nothing against this router.'),
        h('h2', {}, 'Changes'), changes.length ? h('ul', { class: 'plain changes' }, changes) : h('p', { class: 'muted' }, 'Every advertisement said the same.'))));
}

// --- prefixes ---------------------------------------------------------------------
async function prefixesPage() {
  setNav('prefixes');
  const v = await view();
  if (!v) return noCapture();
  const rows = v.prefixes.map((p) => h('tr', {},
    td(mono(p.prefix)),
    td([status(p.status), p.killed ? h('span', { class: 'tag' }, 'invalidated') : null]),
    td(p.routers.map((a) => h('div', {}, routerLink(a)))),
    td(`${p.onLink ? 'on-link' : ''}${p.onLink && p.auto ? ' · ' : ''}${p.auto ? 'SLAAC' : ''}` || '–'),
    td(fmtLife(p.valid), 'num'),
    td(fmtLife(p.preferred), 'num'),
    td(num(p.count), 'num'),
    td(`${since(p.first)} – ${since(p.last)}`, 'small')));
  page.replaceChildren(head('Prefixes', 'Every prefix information option seen, with the lifetimes of its latest announcement.'),
    table([{ label: 'Prefix' }, { label: 'Status' }, { label: 'Announced by' }, { label: 'Use' }, { label: 'Valid', num: true }, { label: 'Preferred', num: true }, { label: 'Times', num: true }, { label: 'Seen' }], rows));
}

// --- neighbors -------------------------------------------------------------------------
let neighborsCache = { key: '', list: null };

async function neighbors() {
  const c = current();
  const key = c.id + ':' + c.version;
  if (neighborsCache.key !== key) neighborsCache = { key, list: await api(`/api/captures/${c.id}/neighbors`) };
  return neighborsCache.list;
}

async function neighborsPage() {
  setNav('neighbors');
  if (!current()) return noCapture();
  const list = await neighbors();
  const ui = state.nbUI;
  const scopes = [...new Set(list.map((n) => n.scope))].sort();
  const body = h('tbody');
  const count = h('span', { class: 'muted' });
  const draw = () => {
    const q = ui.q.trim().toLowerCase();
    const shown = list.filter((n) => (!ui.scope || n.scope === ui.scope) && (!q || n.addr.includes(q) || n.macs.some((m) => m.mac.includes(q))));
    count.textContent = `${shown.length} of ${list.length}`;
    body.replaceChildren(...shown.map((n) => h('tr', { class: 'click', onclick: () => { location.hash = `#/neighbor/${encodeURIComponent(n.addr)}`; } },
      td(neighborLink(n.addr)), td(n.scope), td(n.iid || '–'),
      td(n.macs.length ? n.macs.map((m) => h('div', { class: 'mono small' + (n.macs.length > 1 ? ' bad-text' : '') }, m.mac)) : h('span', { class: 'muted' }, '–')),
      td(num(n.messages), 'num'), td(n.dad ? num(n.dad) : '–', 'num'), td(n.isRouter ? 'yes' : '–'), td(`${since(n.first)} – ${since(n.last)}`, 'small'))));
  };
  const search = h('input', { type: 'search', placeholder: 'address or MAC', value: ui.q, 'aria-label': 'Filter neighbors', oninput: (e) => { ui.q = e.target.value; draw(); } });
  const scope = h('select', { 'aria-label': 'Scope', onchange: (e) => { ui.scope = e.target.value; draw(); } },
    h('option', { value: '' }, 'every scope'), scopes.map((s) => h('option', { value: s, selected: s === ui.scope }, s)));
  draw();
  page.replaceChildren(head('Neighbors', 'Addresses that took part in Neighbor Discovery, and the MAC addresses that spoke for them.'),
    h('div', { class: 'filters' }, search, scope, count),
    h('div', { class: 'table-wrap' }, h('table', {},
      h('thead', {}, h('tr', {}, ['Address', 'Scope', 'Interface ID', 'MAC', 'Messages', 'DAD', 'Router', 'Seen'].map((c, i) => h('th', { class: i === 4 || i === 5 ? 'num' : '' }, c)))), body)));
}

const IID = { 'eui-64': 'EUI-64, made from the MAC address', low: 'low number, set by hand or DHCPv6', random: 'random, privacy or stable-opaque' };

async function neighborPage(addr) {
  setNav('neighbors');
  if (!current()) return noCapture();
  let n;
  try {
    n = await api(`/api/captures/${state.cid}/neighbors/${encodeURIComponent(addr)}`);
  } catch (e) {
    if (e instanceof Unauthorized) throw e;
    page.replaceChildren(head(addr, e.message), h('a', { class: 'btn', href: '#/neighbors' }, 'All neighbors'));
    return;
  }
  const macRows = n.macs.map((m) => h('tr', {}, td(mono(m.mac)), td(num(m.count), 'num'), td(`${since(m.first)} – ${since(m.last)}`)));
  const found = n.findingList.map((f) => h('li', {}, level(f.level), h('div', {}, h('strong', {}, f.title), h('p', {}, f.text))));
  page.replaceChildren(
    head(h('span', { class: 'mono' }, n.addr), `${n.scope} address · ${plural(n.messages, 'message')}`, h('a', { class: 'btn', href: '#/neighbors' }, 'All neighbors')),
    facts([
      ['Interface ID', IID[n.iid] || n.iid || '–'],
      n.eui64Mac ? ['Built from', mono(n.eui64Mac)] : null,
      ['Duplicate checks', n.dad ? plural(n.dad, 'probe') : 'none seen'],
      ['Router flag', n.isRouter ? 'set in its advertisements' : 'never set'],
      ['Seen', `${clock(n.first)} – ${clock(n.last)}`],
    ]),
    h('div', { class: 'cols' },
      h('section', {}, h('h2', {}, 'Link-layer addresses'), table([{ label: 'MAC' }, { label: 'Messages', num: true }, { label: 'Seen' }], macRows),
        n.macs.length > 1 ? h('p', { class: 'hint bad-text' }, 'More than one MAC spoke for this address.') : null),
      h('section', {}, h('h2', {}, 'Findings'), found.length ? h('ul', { class: 'plain found' }, found) : h('p', { class: 'muted' }, 'Nothing against this address.'))));
}

// --- findings ------------------------------------------------------------------------------
async function findingsPage(arg) {
  setNav('findings');
  const v = await view();
  if (!v) return noCapture();
  await checks();
  const ui = state.findUI;
  if (arg) { ui.code = arg; ui.level = ''; }
  const codes = [...new Set(v.findings.map((f) => f.code))];
  const list = h('ul', { class: 'findings' });
  const chips = h('div', { class: 'chips' });
  const draw = () => {
    const shown = v.findings.filter((f) => (!ui.level || f.level === ui.level) && (!ui.code || f.code === ui.code));
    chips.replaceChildren(...[['', 'All', v.findings.length], ['bad', 'Serious', v.summary.levels.bad], ['warn', 'Warnings', v.summary.levels.warn], ['info', 'Notes', v.summary.levels.info]].map(([lv, label, n]) =>
      h('button', { class: 'chip' + (ui.level === lv ? ' on' : ''), 'aria-pressed': String(ui.level === lv), onclick: () => { ui.level = lv; draw(); } }, label, h('small', {}, String(n)))));
    list.replaceChildren(...(shown.length ? shown.map((f, i) => {
      const key = `${f.code}|${f.subject}`;
      const c = checkFor(f.code);
      const open = ui.open.has(key);
      return h('li', { class: `finding ${f.level}${open ? ' open' : ''}` },
        h('button', { class: 'finding-row', 'aria-expanded': String(open), onclick: () => { if (open) ui.open.delete(key); else ui.open.add(key); draw(); } },
          level(f.level), h('span', { class: 'title' }, f.title), h('span', { class: 'code' }, f.code), h('span', { class: 'subject' }, f.subject), h('span', { class: 'count' }, f.count > 1 ? `×${num(f.count)}` : ''), h('span', { class: 'when' }, since(f.last))),
        open ? h('div', { class: 'finding-body', id: `f${i}` },
          h('p', {}, 'Subject ', subjectOf(f), f.router && f.kind !== 'router' ? [' · router ', routerLink(f.router)] : null, ` · ${clock(f.first)} – ${clock(f.last)}`),
          h('p', { class: 'text' }, f.text),
          c.why ? h('p', {}, h('b', {}, 'Why it matters. '), c.why) : null,
          c.fix ? h('p', {}, h('b', {}, 'What to do. '), c.fix) : null) : null);
    }) : [h('li', { class: 'empty' }, 'No finding matches.')]));
  };
  const codePick = h('select', { 'aria-label': 'Finding', onchange: (e) => { ui.code = e.target.value; draw(); } },
    h('option', { value: '' }, 'every finding'), codes.map((c) => h('option', { value: c, selected: c === ui.code }, c)));
  draw();
  page.replaceChildren(head('Findings', 'Worst first, then most recent. Open one for what it means and what to do.'),
    h('div', { class: 'filters' }, chips, codePick), list);
}

// --- policy -------------------------------------------------------------------------------------
async function copyText(btn, text) {
  try {
    await navigator.clipboard.writeText(text);
    btn.textContent = 'Copied';
  } catch {
    btn.textContent = 'Copy failed';
  }
  setTimeout(() => { btn.textContent = 'Copy'; }, 1500);
}

async function policyPage() {
  setNav('policy');
  const pv = await api('/api/policy');
  const draft = current() ? await api(`/api/captures/${state.cid}/learn`) : null;
  const inForce = pv.policy
    ? [h('p', { class: 'muted' }, `${pv.policy.source}: ${plural((pv.policy.routers || []).length, 'router')}, ${plural((pv.policy.prefixes || []).length, 'prefix')}.`), h('pre', { class: 'code' }, pv.text)]
    : h('p', { class: 'muted' }, 'None. Without a policy the first router seen is the baseline and every other router is new. Start ravenring with -policy to name the routers you expect.');
  const copy = h('button', { class: 'btn small', onclick: (e) => copyText(e.target, draft.text) }, 'Copy');
  const learned = draft
    ? [h('p', { class: 'muted' }, 'Routers that behaved, and what they handed out. Review it before use.'), h('div', { class: 'pre-wrap' }, copy, h('pre', { class: 'code' }, draft.text)),
      draft.skipped.length ? h('ul', { class: 'plain skipped' }, draft.skipped.map((s) => h('li', {}, s))) : null]
    : h('p', { class: 'muted' }, 'Load a capture to draft a policy from it.');

  const area = h('textarea', { rows: 9, spellcheck: 'false', 'aria-label': 'Policy to check', placeholder: 'router fe80::1 mac 00:00:5e:00:53:01 name gw\nprefix 2001:db8:10::/64\ndns 2001:db8:10::53' }, state.checkText);
  const out = h('div', { class: 'check-out' });
  const show = () => {
    const r = state.checkResult;
    if (!r) return out.replaceChildren();
    out.replaceChildren(r.ok
      ? h('p', { class: 'ok-text' }, `Reads fine: ${plural((r.policy.routers || []).length, 'router')}, ${plural((r.policy.prefixes || []).length, 'prefix')}, ${plural((r.policy.dns || []).length, 'DNS server')}.`)
      : h('p', { class: 'bad-text mono' }, r.error));
  };
  const run = async () => {
    state.checkText = area.value;
    state.checkResult = await api('/api/policy/check', { method: 'POST', body: area.value });
    show();
  };
  area.addEventListener('keydown', (e) => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); run(); } });
  show();
  page.replaceChildren(head('Policy', 'Which routers may advertise on this link, and what they may hand out.'),
    h('div', { class: 'cols' },
      h('section', {}, h('h2', {}, 'In force'), inForce),
      h('section', {}, h('h2', {}, 'Drafted from this capture'), learned)),
    h('section', {}, h('h2', {}, 'Check a policy', h('small', {}, 'Ctrl+Enter')), area, h('div', { class: 'row' }, h('button', { class: 'btn primary', onclick: run }, 'Check')), out,
      h('details', { class: 'syntax' }, h('summary', {}, 'Statements'),
        h('table', { class: 'kv' }, h('tbody', {}, [
          ['router ADDR [mac MAC] [name NAME] [pref low|medium|high]', 'a router allowed to advertise, by its link-local address'],
          ['prefix PREFIX', 'a prefix routers may announce; longer ones inside it are allowed too'],
          ['dns ADDR', 'a recursive DNS server routers may hand out'],
          ['domain NAME', 'a DNS search domain routers may hand out'],
          ['mtu N', 'the link MTU advertisements must carry'],
          ['hoplimit N', 'the hop limit advertisements must carry'],
          ['managed yes|no, other yes|no', 'the DHCPv6 flags advertisements must carry'],
        ].map(([k, d]) => h('tr', {}, h('th', { class: 'mono' }, k), h('td', {}, d))))))));
}

// --- captures ----------------------------------------------------------------------------------------
async function capturesPage() {
  setNav('captures');
  const statusLine = h('p', { class: 'status-line' });
  const input = h('input', { type: 'file', accept: '.pcap,.pcapng,.cap', hidden: true });
  const drop = h('div', { class: 'drop' },
    h('strong', {}, 'Drop a pcap or pcapng file here'),
    h('span', {}, 'or ', h('button', { class: 'linkish', onclick: () => input.click() }, 'choose one'), '. It is read in memory; nothing is sent anywhere else.'));
  const upload = async (file) => {
    if (!file) return;
    statusLine.className = 'status-line';
    statusLine.textContent = `Reading ${file.name}…`;
    try {
      const info = await api(`/api/captures?name=${encodeURIComponent(file.name)}`, { method: 'POST', body: file });
      state.cid = info.id;
      sessionStorage.setItem('ravenring.capture', state.cid);
      statusLine.textContent = `${info.name}: ${plural(info.stats.nd, 'ND message')} in ${plural(info.frames, 'frame')}.`;
      await refreshCaptures();
      location.hash = '#/link';
    } catch (e) {
      if (e instanceof Unauthorized) throw e;
      statusLine.className = 'status-line bad-text';
      statusLine.textContent = e.message;
    }
  };
  input.addEventListener('change', () => upload(input.files[0]));
  drop.addEventListener('dragover', (e) => { e.preventDefault(); drop.classList.add('over'); });
  drop.addEventListener('dragleave', () => drop.classList.remove('over'));
  drop.addEventListener('drop', (e) => { e.preventDefault(); drop.classList.remove('over'); upload(e.dataTransfer.files[0]); });

  const rows = state.captures.map((c) => {
    const skipped = Object.values(c.skipped || {}).reduce((a, b) => a + b, 0);
    return h('tr', {},
      td([h('a', { href: '#/link', onclick: () => pick(c.id) }, c.name), h('div', { class: 'muted small' }, c.source)]),
      td(c.format ? `${c.format} · ${c.link}` : '–'),
      td(num(c.frames), 'num'),
      td(num(c.stats.nd), 'num'),
      td(skipped ? num(skipped) : '–', 'num'),
      td(c.live ? h('span', { class: 'status allowed' }, 'live') : c.error ? h('span', { class: 'status unlisted', title: c.error }, 'stopped early') : h('span', { class: 'status seen' }, 'read')),
      td(h('div', { class: 'actions' }, ['markdown', 'json', 'table'].map((f) => h('a', { class: 'btn small', href: withToken(`/api/captures/${c.id}/report?format=${f}`) }, f === 'table' ? 'text' : f)))));
  });
  page.replaceChildren(head('Captures', 'Files this panel has read. Reports carry the summary and every finding.'),
    table([{ label: 'Name' }, { label: 'Format' }, { label: 'Frames', num: true }, { label: 'ND', num: true }, { label: 'Not IPv6', num: true }, { label: 'State' }, { label: 'Report' }], rows),
    h('section', {}, h('h2', {}, 'Add a capture'),
      state.meta && state.meta.uploads ? [drop, input, statusLine] : h('p', { class: 'muted' }, 'Uploads are turned off for this panel (-max-upload 0). Start it with the files instead.')));
}

// --- about ---------------------------------------------------------------------------------------------
async function aboutPage() {
  setNav('about');
  const m = state.meta || {};
  const all = await checks();
  page.replaceChildren(head('About', `ravenring ${m.version || ''} · ${m.mode || ''} mode`),
    h('div', { class: 'prose' },
      h('p', {}, 'ravenring reads packet captures and audits IPv6 Neighbor Discovery: the router advertisements that tell hosts where the default route is, which prefixes to build addresses from and which DNS servers to ask, and the solicitations and advertisements hosts use to find each other. It never sends a packet.'),
      h('h2', {}, 'Why it matters'),
      h('p', {}, 'Neighbor Discovery has no authentication. Any machine on the link can announce itself as a router, take over the default route, hand out its own DNS server, withdraw a real router or claim another host’s address. RA guard on switches stops much of it, but fragmented and padded advertisements slip past older implementations.'),
      h('h2', {}, 'Policy'),
      h('p', {}, 'A policy names the routers allowed to advertise and what they may hand out. Without one, ravenring takes the first router it sees as the baseline. ', h('code', {}, 'ravenring learn'), ' drafts a policy from a capture of a healthy link.'),
      h('h2', {}, 'What it checks'),
      h('table', { class: 'kv checks' }, h('tbody', {}, all.map((c) => h('tr', {}, h('th', {}, level(c.level)), h('td', {}, h('strong', {}, c.title), h('span', { class: 'code' }, c.code), h('p', {}, c.why)))))),
      h('h2', {}, 'Privacy'),
      h('p', {}, 'Captures stay in this process. The panel listens on loopback unless started with ', h('code', {}, '-listen-any'), ', which needs a token.')));
}

// --- token prompt -------------------------------------------------------------------------------------------
function askToken() {
  const input = h('input', { type: 'password', placeholder: 'token', 'aria-label': 'API token' });
  const form = h('form', { class: 'token-form', onsubmit: (e) => { e.preventDefault(); state.token = input.value; sessionStorage.setItem('ravenring.token', state.token); boot(); } },
    input, h('button', { class: 'btn primary', type: 'submit' }, 'Open'));
  page.replaceChildren(head('Token needed', 'This panel was started with a token. Paste it to continue.'), form);
  input.focus();
}

// --- capture picker and navigation ----------------------------------------------------------------------------
function pick(id) {
  state.cid = id;
  sessionStorage.setItem('ravenring.capture', id);
  renderPicker();
}

function renderPicker() {
  const sel = $('#capture-pick');
  sel.replaceChildren(...(state.captures.length
    ? state.captures.map((c) => h('option', { value: c.id, selected: c.id === state.cid }, `${c.name}${c.live ? ' · live' : ''}`))
    : [h('option', { value: '' }, 'no capture')]));
}

$('#capture-pick').addEventListener('change', (e) => { pick(e.target.value); route(); });

function setNav(name) {
  for (const a of document.querySelectorAll('.tabs a')) {
    if (a.dataset.page === name) a.setAttribute('aria-current', 'page');
    else a.removeAttribute('aria-current');
  }
}

let busy = false;
let again = false;

async function route(keep) {
  if (busy) { again = true; return; }
  busy = true;
  hideTip();
  const [path, query] = (location.hash || '#/link').split('?');
  const [, name, ...rest] = path.split('/');
  const arg = decodeURIComponent(rest.join('/'));
  const y = keep ? window.scrollY : 0;
  try {
    switch (name) {
      case 'routers': await routersPage(); break;
      case 'router': await routerPage(arg); break;
      case 'prefixes': await prefixesPage(); break;
      case 'neighbors': await neighborsPage(); break;
      case 'neighbor': await neighborPage(arg); break;
      case 'findings': await findingsPage(keep ? '' : query); break;
      case 'policy': await policyPage(); break;
      case 'captures': await capturesPage(); break;
      case 'about': await aboutPage(); break;
      default: await linkPage();
    }
    if (keep) window.scrollTo(0, y);
  } catch (e) {
    if (e instanceof Unauthorized) askToken();
    else page.replaceChildren(head('Something went wrong', e.message));
  } finally {
    busy = false;
    if (again) { again = false; route(true); }
  }
}

window.addEventListener('hashchange', () => { route(); page.focus({ preventScroll: true }); window.scrollTo(0, 0); });

async function refreshCaptures() {
  state.captures = await api('/api/captures');
  if (!current() && state.captures.length) state.cid = state.captures[0].id;
  renderPicker();
}

let lastRefresh = 0;
let pending = null;

function onCaptures(list) {
  const before = current();
  state.captures = list;
  if (!current() && list.length) state.cid = list[0].id;
  renderPicker();
  const now = current();
  if (!now || (before && before.version === now.version && before.id === now.id)) return;
  // Redraw at most every two seconds while a capture grows, and never
  // under someone typing.
  clearTimeout(pending);
  const wait = Math.max(0, 2000 - (Date.now() - lastRefresh));
  pending = setTimeout(() => {
    const name = (location.hash || '').split('/')[1];
    const active = document.activeElement;
    if (name === 'about' || name === 'policy' || (active && (active.tagName === 'INPUT' || active.tagName === 'TEXTAREA'))) return;
    lastRefresh = Date.now();
    route(true);
  }, wait);
}

function stream() {
  const conn = $('#conn');
  const es = new EventSource(withToken('/api/stream'));
  es.addEventListener('hello', (e) => { conn.className = 'conn on'; conn.title = 'connected'; onCaptures(JSON.parse(e.data)); });
  es.addEventListener('captures', (e) => onCaptures(JSON.parse(e.data)));
  es.onerror = () => { conn.className = 'conn off'; conn.title = 'reconnecting'; };
}

async function boot() {
  const params = new URLSearchParams(location.search);
  state.token = params.get('token') || sessionStorage.getItem('ravenring.token') || state.token;
  if (params.get('token')) {
    sessionStorage.setItem('ravenring.token', state.token);
    history.replaceState(null, '', location.pathname + location.hash);
  }
  try {
    state.meta = await api('/api/meta');
  } catch (e) {
    if (e instanceof Unauthorized) return askToken();
    page.replaceChildren(head('Cannot reach ravenring', e.message));
    return;
  }
  state.captures = state.meta.captures;
  if (!current() && state.captures.length) state.cid = state.captures[0].id;
  renderPicker();
  stream();
  route();
}

boot();
