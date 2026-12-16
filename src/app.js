import { analyze, duration, INTERNAL_ID, RESULT_LABEL, resultLevel, domainOf, fileRisk } from './parser.js';
import { SAFE_SAMPLE, PHISHING_SAMPLE, MICROSOFT_SAMPLE } from './samples.js';
import { explain, decode } from './glossary.js';
import { CATEGORY, VERDICT, SAFETY_TIP, DIRECTION, sclMeaning, bclMeaning, compauthReason } from './microsoft.js';

const $ = (s) => document.querySelector(s);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const toDoc = (html) => { try { return new DOMParser().parseFromString(html, 'text/html'); } catch { return null; } };
const reduceMotion = matchMedia('(prefers-reduced-motion: reduce)');
const narrow = matchMedia('(max-width: 959px)');

// ---------- time zone ----------

const ZONES = ['Asia/Makassar', 'Asia/Jakarta', 'Asia/Jayapura', 'Asia/Bangkok', 'Asia/Ho_Chi_Minh', 'Asia/Singapore', 'Australia/Sydney', 'Europe/Berlin', 'Europe/London', 'America/New_York', 'America/Los_Angeles', 'UTC'];
const localZone = Intl.DateTimeFormat().resolvedOptions().timeZone;
if (!ZONES.includes(localZone)) ZONES.unshift(localZone);
let zone = localZone;
try { const saved = localStorage.getItem('unfold-tz'); if (saved && ZONES.includes(saved)) zone = saved; } catch { /* storage blocked */ }

const offsetName = (tz) => {
  try { return new Intl.DateTimeFormat('en', { timeZone: tz, timeZoneName: 'shortOffset' }).formatToParts(new Date()).find((p) => p.type === 'timeZoneName')?.value || ''; } catch { return ''; }
};
const city = (tz) => (tz === 'UTC' ? 'UTC' : tz.split('/').pop().replace(/_/g, ' '));
$('#tz').innerHTML = ZONES.map((z) => `<option value="${esc(z)}">${esc(z === 'UTC' ? 'UTC' : `${city(z)} (${offsetName(z)})`)}</option>`).join('');
$('#tz').value = zone;

const zoneLabel = () => (zone === 'UTC' ? 'UTC' : offsetName(zone));
const fmt = (t, opts) => new Intl.DateTimeFormat('en-GB', { timeZone: zone, hour12: false, ...opts }).format(t);
const formatTime = (t) => (t == null ? 'No time recorded'
  : `${fmt(t, { weekday: 'short', day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' })} ${zoneLabel()}`);
const waitClass = (g) => (g == null ? '' : g < 0 ? 'skew' : g > 36e5 ? 'stuck' : g > 3e5 ? 'slow' : '');

// ---------- state ----------

let model = null;
let lines = [];          // the pasted text, split into lines
let targets = [];        // selectable things: findings (c0, c1 ...) and route stops (s0, s1 ...)
let selected = null;     // key of the selected target
let mode = 'edit';
let expanded = new Set(); // collapsed base64 runs the user opened
let findHits = [];
let findAt = -1;

// ---------- locating a finding in the source ----------

const findIn = (line, text) => (text ? line.toLowerCase().indexOf(text.toLowerCase()) : -1);

// Turns a ref from the parser into line numbers and character ranges to mark.
function locate(ref) {
  if (ref.body) {
    const tries = [ref.text, ref.text && ref.text.replace(/&/g, '&amp;'), ref.fallback].filter(Boolean);
    for (const t of tries) {
      for (let i = model.bodyLine; i < lines.length; i++) {
        const at = findIn(lines[i], t);
        if (at >= 0) return { rows: [i], marks: [{ line: i, from: at, to: at + t.length }] };
      }
    }
    return { rows: [], marks: [] };
  }
  const h = model.headers[ref.header];
  const rows = [];
  for (let i = h.start; i <= h.end; i++) rows.push(i);
  const marks = [];
  if (ref.text) {
    for (const i of rows) {
      const at = findIn(lines[i], ref.text);
      if (at >= 0) { marks.push({ line: i, from: at, to: at + ref.text.length }); break; }
    }
  }
  // No text to mark, or the text wraps across lines: mark the header name instead.
  if (!marks.length) {
    const nameEnd = lines[h.start].indexOf(':');
    if (nameEnd > 0) marks.push({ line: h.start, from: 0, to: nameEnd });
  }
  return { rows, marks };
}

function buildTargets() {
  targets = [];
  model.checks.forEach((c, i) => {
    const spots = c.refs.map(locate);
    targets.push({
      key: `c${i}`, level: c.level, rows: [...new Set(spots.flatMap((s) => s.rows))].sort((a, b) => a - b), marks: spots.flatMap((s) => s.marks),
      headers: c.refs.filter((r) => !r.body).map((r) => r.header), body: c.refs.some((r) => r.body),
    });
  });
}
function targetByKey(key) {
  if (/^h\d+$/.test(key) && model?.headers) {
    const i = Number(key.slice(1));
    const h = model.headers[i];
    if (!h) return null;
    const rows = [];
    for (let n = h.start; n <= h.end; n++) rows.push(n);
    return { key, rows, marks: [], headers: [i] };
  }
  return targets.find((t) => t.key === key) || stopTargets.get(key);
}
const headerAtLine = (line) => (model?.headers || []).findIndex((h) => line >= h.start && line <= h.end);
let stopTargets = new Map();

// ---------- source view ----------

const BASE64_LINE = /^[A-Za-z0-9+/]{40,}={0,2}$/;
function base64Runs() {
  const runs = [];
  let start = -1;
  for (let i = model.bodyLine; i <= lines.length; i++) {
    const hit = i < lines.length && BASE64_LINE.test(lines[i]);
    if (hit && start < 0) start = i;
    if (!hit && start >= 0) { if (i - start >= 8) runs.push([start, i - 1]); start = -1; }
  }
  return runs;
}

function renderSource() {
  const box = $('#lines');
  if (!model || model.status !== 'ok') { box.innerHTML = ''; return; }
  const headerStarts = new Map(model.headers.map((h) => [h.start, h]));
  const marksByLine = new Map();
  const levelByLine = new Map();
  const rank = { bad: 0, warn: 1, ok: 2, info: 3 };
  targets.forEach((t, i) => {
    for (const m of t.marks) {
      if (!marksByLine.has(m.line)) marksByLine.set(m.line, []);
      marksByLine.get(m.line).push({ ...m, level: t.level, key: t.key, order: i });
    }
    for (const r of t.rows) if (!levelByLine.has(r) || rank[t.level] < rank[levelByLine.get(r)]) levelByLine.set(r, t.level);
  });
  findHits.forEach((f, n) => {
    if (!marksByLine.has(f.line)) marksByLine.set(f.line, []);
    marksByLine.get(f.line).push({ ...f, level: 'find', key: '', order: 1e6 + n, hit: n });
  });

  const runs = base64Runs();
  const out = [];
  for (let i = 0; i < lines.length; i++) {
    const run = runs.find((r) => r[0] === i);
    if (run && !expanded.has(run[0])) {
      out.push(lineHtml(i, headerStarts, marksByLine, levelByLine), lineHtml(i + 1, headerStarts, marksByLine, levelByLine));
      const hidden = run[1] - run[0] - 1;
      out.push(`<div class="ln fold"><span class="no"></span><button type="button" class="unfold-run" data-run="${run[0]}">Show ${hidden} more lines of encoded data</button></div>`);
      i = run[1];
      continue;
    }
    out.push(lineHtml(i, headerStarts, marksByLine, levelByLine));
  }
  box.innerHTML = out.join('');
  $('#source-meta').textContent = `${lines.length} lines, ${model.headers.length} headers`;
  applySelection(false);
}

function lineHtml(i, headerStarts, marksByLine, levelByLine) {
  const text = lines[i] ?? '';
  const isBody = i >= model.bodyLine;
  const header = headerStarts.get(i);
  // Non-overlapping marks, highest severity first.
  const marks = (marksByLine.get(i) || []).sort((a, b) => a.order - b.order);
  const kept = [];
  for (const m of marks) if (!kept.some((k) => m.from < k.to && m.to > k.from)) kept.push(m);
  kept.sort((a, b) => a.from - b.from);

  let html = '';
  let pos = 0;
  const nameEnd = header ? text.indexOf(':') + 1 : 0;
  const plain = (from, to) => {
    // Header names get their own style so the structure is readable at a glance.
    if (from < nameEnd) {
      const cut = Math.min(to, nameEnd);
      return `<span class="hn">${esc(text.slice(from, cut))}</span>${esc(text.slice(cut, to))}`;
    }
    return esc(text.slice(from, to));
  };
  for (const m of kept) {
    html += plain(pos, m.from);
    const attrs = m.level === 'find' ? `class="mk find" data-hit="${m.hit}"` : `class="mk ${m.level}" data-key="${m.key}"`;
    html += `<mark ${attrs}>${plain(m.from, m.to)}</mark>`;
    pos = m.to;
  }
  html += plain(pos, text.length);
  const level = levelByLine.get(i);
  return `<div class="ln${isBody ? ' body' : ''}${level ? ` has-${level}` : ''}" data-line="${i}"><span class="no">${i + 1}</span><span class="tx">${html || ' '}</span></div>`;
}

// ---------- selection ----------

function applySelection(scroll) {
  document.querySelectorAll('.ln.on, .mk.on').forEach((el) => el.classList.remove('on'));
  document.querySelectorAll('[aria-pressed="true"]').forEach((el) => el.setAttribute('aria-pressed', 'false'));
  const t = selected ? targetByKey(selected) : null;
  renderExplain(t);
  if (!selected) return;
  if (!t) { selected = null; return; }
  document.querySelectorAll(`[data-target="${selected}"]`).forEach((el) => el.setAttribute('aria-pressed', 'true'));
  for (const r of t.rows) $(`.ln[data-line="${r}"]`)?.classList.add('on');
  document.querySelectorAll(`.mk[data-key="${selected}"]`).forEach((el) => el.classList.add('on'));
  if (scroll && t.rows.length) scrollToLine(t.rows[0]);
  else if (t.rows.length) keepVisible(t.rows[0]);
}

// The explainer can shrink the source box; keep the selected line in view without a jump.
function keepVisible(line) {
  const box = $('#lines');
  const row = box.querySelector(`.ln[data-line="${line}"]`);
  if (!row) return;
  const top = row.offsetTop, bottom = top + row.offsetHeight;
  if (top < box.scrollTop || bottom > box.scrollTop + box.clientHeight) box.scrollTop = Math.max(0, top - box.clientHeight / 3);
}

function scrollToLine(i) {
  const runs = base64Runs();
  const run = runs.find((r) => i > r[0] + 1 && i <= r[1]);
  if (run && !expanded.has(run[0])) { expanded.add(run[0]); renderSource(); }
  const box = $('#lines');
  const row = box.querySelector(`.ln[data-line="${i}"]`);
  if (!row) return;
  const behavior = reduceMotion.matches ? 'auto' : 'smooth';
  box.scrollTo({ top: Math.max(0, row.offsetTop - box.clientHeight / 3), behavior });
  // On narrow screens the source sits above the report, so bring it into view first.
  const pane = $('#source-pane').getBoundingClientRect();
  if (narrow.matches && (pane.bottom < 80 || pane.top > innerHeight - 80)) $('#source-pane').scrollIntoView({ block: 'start', behavior });
}

function select(key, { scrollSource = true, toggle = true } = {}) {
  selected = toggle && selected === key ? null : key;
  if (mode !== 'read' && selected) setMode('read');
  applySelection(scrollSource);
}

// ---------- header explainer ----------

function renderExplain(t) {
  const box = $('#explain');
  if (!model || model.status !== 'ok') { box.innerHTML = ''; return; }
  const i = t?.headers?.[0];
  if (i == null || !model.headers[i]) {
    box.innerHTML = t?.body
      ? '<p class="explain-empty">This finding comes from the message body, below the headers.</p>'
      : '<p class="explain-empty">Select a header line to see what it means. In the source, the up and down arrow keys step through headers.</p>';
    return;
  }
  const h = model.headers[i];
  const same = model.headers.filter((x) => x.name.toLowerCase() === h.name.toLowerCase());
  const nth = same.indexOf(h) + 1;
  const note = explain(h.name);
  const rows = decode(h, { hop: model.hops.find((x) => x.header === i), formatTime, date: model.date });
  const lineText = h.start === h.end ? `Line ${h.start + 1}` : `Lines ${h.start + 1} to ${h.end + 1}`;
  const more = (t.headers?.length || 0) > 1 ? `<p class="explain-more">This finding also uses ${t.headers.length - 1} more ${t.headers.length === 2 ? 'header' : 'headers'}, highlighted in the source.</p>` : '';
  box.innerHTML = `
    <div class="explain-head"><code class="explain-name">${esc(h.name)}</code><span class="explain-lines">${lineText}${same.length > 1 ? `, ${nth} of ${same.length} from the top` : ''}</span></div>
    <p class="explain-summary">${esc(note.summary)}</p>
    ${note.tip ? `<p class="explain-tip">${esc(note.tip)}</p>` : ''}
    ${rows.length ? `<table class="explain-rows"><tbody>${rows.map((r) => `<tr><th scope="row">${esc(r.label)}</th><td><code>${esc(r.value)}</code>${r.note ? `<span>${esc(r.note)}</span>` : ''}</td></tr>`).join('')}</tbody></table>` : ''}
    ${more}`;
}

// ---------- report ----------

function setVerdict(level, word, sub) {
  $('#verdict').dataset.level = level;
  $('#verdict-word').textContent = word;
  $('#verdict-sub').textContent = sub;
}

function renderPostmark(m) {
  const pm = $('#postmark');
  const show = !!m && m.status === 'ok';
  pm.toggleAttribute('hidden', !show); // SVG elements have no `hidden` property
  if (!show) return;
  if (m.date == null) {
    $('#pm-day').textContent = 'No date';
    $('#pm-year').textContent = '';
    $('#pm-time').textContent = '';
  } else {
    $('#pm-day').textContent = fmt(m.date, { day: 'numeric', month: 'short' });
    $('#pm-year').textContent = fmt(m.date, { year: 'numeric' });
    $('#pm-time').textContent = `${fmt(m.date, { hour: '2-digit', minute: '2-digit' })} ${zoneLabel()}`;
    // Squeeze long zone names so the time stays inside the inner ring.
    const time = $('#pm-time');
    if (time.textContent.length > 9) { time.setAttribute('textLength', '72'); time.setAttribute('lengthAdjust', 'spacingAndGlyphs'); } else time.removeAttribute('textLength');
  }
}

const sourceLabel = (t) => {
  if (!t || !t.rows.length) return 'Missing from the headers';
  const firsts = [];
  for (const r of t.rows) if (!firsts.length || r !== firsts[firsts.length - 1].last + 1) firsts.push({ first: r, last: r }); else firsts[firsts.length - 1].last = r;
  const shown = firsts.slice(0, 3).map((g) => g.first + 1);
  return `${shown.length > 1 ? 'Lines' : 'Line'} ${shown.join(', ')}${firsts.length > 3 ? ' and more' : ''}`;
};

function render() {
  const m = model;
  const ready = m && m.status === 'ok';
  $('#results').hidden = !ready;
  $('#findings-block').hidden = !ready;
  $('#empty').hidden = ready;
  $('#copy').hidden = !ready;
  $('#annotate').hidden = !(ready && mode === 'edit');
  renderPostmark(m);
  if (!m || m.status === 'empty') { setVerdict('none', 'Nothing to read yet', 'Paste headers to start.'); return; }
  if (m.status === 'unreadable') { setVerdict('none', 'No headers found', 'Copy again from the first Delivered-To or Received line, down to the end of the message.'); return; }

  setVerdict(m.verdict.level, m.verdict.label, `${m.from.email || 'Unknown sender'}, "${m.subject || 'No subject'}"`);
  $('#checks').innerHTML = m.checks.map((c, i) => {
    const key = `c${i}`;
    return `<li><button type="button" class="finding ${c.level}" data-target="${key}" aria-pressed="false">
      <span class="dot" aria-hidden="true"></span>
      <span class="finding-body"><b>${esc(c.title)}</b><span class="detail">${esc(c.detail)}</span><span class="where">${esc(sourceLabel(targets[i]))}</span></span>
    </button></li>`;
  }).join('');

  renderRoute(m);
  renderAuth(m);
  renderMicrosoft(m);
  renderDetails(m);
  renderContent(m);
}

function renderRoute(m) {
  const hops = m.hops;
  const stops = [];
  stopTargets = new Map();
  if (hops.length) {
    const dateIndex = m.indexOf('Date');
    stops.push({ name: hops[0].from || 'Sender computer', tag: 'Origin', time: m.date, timeNote: 'written', meta: [hops[0].ip && `IP ${hops[0].ip}`, m.mailer].filter(Boolean), headers: [dateIndex, hops[0].header].filter((x) => x >= 0) });
    hops.forEach((x, i) => stops.push({
      name: INTERNAL_ID.test(x.by) ? 'Internal relay' : (x.by || 'Unnamed server'),
      tag: i === hops.length - 1 ? 'Inbox' : '',
      time: x.time,
      meta: [x.from && `from ${x.from}${x.ip ? ` [${x.ip}]` : ''}`, x.with && `over ${x.with}`, x.for && `for ${x.for}`].filter(Boolean),
      headers: [x.header],
    }));
    let prev = null;
    for (const s of stops) { s.gap = prev != null && s.time != null ? s.time - prev : null; if (s.time != null) prev = s.time; }
  }
  stops.forEach((s, i) => {
    const spots = s.headers.map((h) => locate({ header: h }));
    stopTargets.set(`s${i}`, { key: `s${i}`, level: 'route', rows: spots.flatMap((p) => p.rows), marks: [], headers: [...s.headers].reverse() });
  });
  $('#route').innerHTML = stops.length ? stops.map((s, i) => {
    const next = stops[i + 1];
    const cls = ['stop', i === 0 && 'first', i === stops.length - 1 && 'last', next && waitClass(next.gap)].filter(Boolean).join(' ');
    const wait = s.gap == null ? '' : s.gap < 0 ? `<span class="wait skew">clock ${esc(duration(s.gap))} off</span>` : `<span class="wait ${waitClass(s.gap)}">+${esc(duration(s.gap))}</span>`;
    return `<li class="${cls}"><span class="stop-dot" aria-hidden="true"></span>
      <button type="button" class="stop-btn" data-target="s${i}" aria-pressed="false">
        <span class="stop-head"><span class="stop-name">${esc(s.name)}</span>${s.tag ? `<span class="stop-tag">${esc(s.tag)}</span>` : ''}${wait}</span>
        <span class="stop-time">${esc(formatTime(s.time))}${s.timeNote ? ` <span class="muted">(${esc(s.timeNote)})</span>` : ''}</span>
        ${s.meta.length ? `<span class="stop-meta">${s.meta.map(esc).join('<br>')}</span>` : ''}
      </button></li>`;
  }).join('') : '<li class="muted">This message has no Received headers.</li>';
  const times = stops.map((s) => s.time).filter((t) => t != null);
  $('#route-sum').textContent = hops.length ? `${hops.length} ${hops.length === 1 ? 'server' : 'servers'}, ${duration(times.length > 1 ? times[times.length - 1] - times[0] : null)} in transit` : '';
}

function renderAuth(m) {
  const row = (name, a, detail) => `<div class="${a.result ? resultLevel(a.result) : 'warn'}"><span class="auth-name">${name}</span><span class="auth-result">${esc(RESULT_LABEL[a.result] || a.result)}</span><span class="auth-detail">${esc(detail || 'No details')}</span></div>`;
  $('#auth').innerHTML =
    row('SPF', m.spf, [domainOf(m.spf.mailFrom), m.spf.ip && `IP ${m.spf.ip}`].filter(Boolean).join(', ')) +
    row('DKIM', m.dkim, m.dkimAll.map((x) => `${x.domain} (${x.result})`).join(', ')) +
    row('DMARC', m.dmarc, [m.dmarc.headerFrom, m.dmarc.policy && `policy ${m.dmarc.policy}`, m.dmarc.action && `action ${m.dmarc.action}`].filter(Boolean).join(', '));
  $('#sigs').innerHTML = m.signatures.length
    ? m.signatures.map((s) => `<li><code>d=${esc(s.domain)}</code>, selector <code>${esc(s.selector)}</code></li>`).join('')
    : '<li>None</li>';
}

function renderMicrosoft(m) {
  const ms = m.microsoft;
  $('#ms-block').hidden = !ms;
  if (!ms) return;
  const label = (map, code) => (map[code] ? (Array.isArray(map[code]) ? map[code][1] : map[code]) : '');
  const ca = m.compauth;
  const rows = [
    ['Threat category', ms.cat, label(CATEGORY, ms.cat)],
    ['Filter verdict', ms.sfv && `SFV:${ms.sfv}`, label(VERDICT, ms.sfv)],
    ['Spam confidence', ms.scl !== '' && `SCL:${ms.scl}`, sclMeaning(ms.scl)],
    ['Bulk complaint level', ms.bcl !== '' && `BCL:${ms.bcl}`, bclMeaning(ms.bcl)],
    ['Safety tip', ms.sfty && `SFTY:${ms.sfty}`, label(SAFETY_TIP, ms.sfty)],
    ['Composite auth', ca && `compauth=${ca.result}${ca.reason ? ` reason=${ca.reason}` : ''}`, ca ? compauthReason(ca.reason) : ''],
    ['Direction', ms.dir, DIRECTION[ms.dir] || ''],
    ['Connecting IP', ms.cip, ms.ctry ? `Country: ${ms.ctry}` : ''],
    ['Reverse DNS', ms.ptr, ''],
    ['HELO name', ms.helo, ''],
    ['Sender class', ms.authAs, ms.authAs.toLowerCase() === 'internal' ? 'Treated as mail from inside the organization' : ms.authAs ? 'Treated as mail from outside the organization' : ''],
  ].filter((r) => r[1]);
  $('#ms tbody').innerHTML = rows.map((r) => `<tr><td>${esc(r[0])}</td><td><code>${esc(r[1])}</code>${r[2] ? `<span class="ms-note">${esc(r[2])}</span>` : ''}</td></tr>`).join('');
}

function renderDetails(m) {
  const rows = [
    ['From', m.from.email], ['Display name', m.from.name], ['Reply-To', m.replyTo.email], ['Return-Path', m.returnPath],
    ['To', m.to.join(', ')], ['Cc', m.cc.join(', ')], ['Delivered to', m.recipients.join(', ')], ['List or group', m.list],
    ['Subject', m.subject], ['Sent', m.date != null ? formatTime(m.date) : ''], ['Message-ID', m.messageId],
    ['Mail client', m.mailer], ['Language', m.language],
  ].filter((r) => r[1]);
  $('#details tbody').innerHTML = rows.map((r) => `<tr><td>${esc(r[0])}</td><td>${esc(r[1])}</td></tr>`).join('');
}

const size = (n) => (n > 1048576 ? `${(n / 1048576).toFixed(1)} MB` : `${Math.max(1, Math.round(n / 1024))} KB`);

function renderContent(m) {
  $('#files').innerHTML = m.attachments.length
    ? m.attachments.map((a) => `<li class="${fileRisk(a.name)}"><b>${esc(a.name)}</b><small>${esc(a.type)}, ${size(a.size)}${a.inline ? ', image inside the message' : ''}</small></li>`).join('')
    : '<li class="none">No attachments.</li>';
  const cols = ['Text', 'Goes to', 'Domain', 'Notes'];
  $('#links').innerHTML = m.links.length
    ? `<div class="scroll"><table class="links"><thead><tr>${cols.map((c) => `<th>${c}</th>`).join('')}</tr></thead><tbody>${m.links.map((l) => {
      const cells = [esc(l.text || '-'), `<code>${esc(l.href.length > 160 ? l.href.slice(0, 160) + '…' : l.href)}</code>`, esc(l.host || '-'),
        `<span>${l.flags.length ? l.flags.map((f) => `<span class="flag ${f[0]}">${esc(f[1])}</span>`).join('') : '<span class="muted">None</span>'}</span>`];
      return `<tr>${cells.map((c, i) => `<td data-label="${cols[i]}">${c}</td>`).join('')}</tr>`;
    }).join('')}</tbody></table></div>`
    : '<p class="muted">No links.</p>';
  $('#preview').textContent = m.preview.slice(0, 5000) || 'No readable text part.';
}

// ---------- modes ----------

function setMode(next, { animate = false } = {}) {
  const ready = model && model.status === 'ok';
  mode = next === 'read' && ready ? 'read' : 'edit';
  $('#editor').hidden = mode === 'read';
  $('#reader').hidden = mode !== 'read';
  $('#edit').hidden = mode !== 'read';
  $('#paste-hint').hidden = mode === 'read';
  $('#annotate').hidden = !(ready && mode === 'edit');
  if (mode === 'read') {
    renderSource();
    if (animate && !reduceMotion.matches) {
      for (const el of [$('#findings-block'), $('#results')]) {
        el.classList.remove('unfolding');
        void el.offsetWidth; // restart the animation
        el.classList.add('unfolding');
      }
    }
  }
}

function run() {
  const text = $('#raw').value.replace(/\r\n?/g, '\n');
  model = analyze(text, toDoc);
  lines = text.split('\n');
  $('#lines').scrollTop = 0;
  selected = null;
  expanded = new Set();
  $('#find').value = '';
  findHits = [];
  findAt = -1;
  $('#find-count').textContent = '';
  if (model.status === 'ok') buildTargets(); else targets = [];
  render();
  if (model.status !== 'ok') setMode('edit');
  else if (mode === 'read') renderSource();
}

function load(text, note, { read = true } = {}) {
  $('#raw').value = text;
  $('#note').textContent = note || '';
  run();
  setMode(read ? 'read' : 'edit', { animate: read });
}

// ---------- find in source ----------

function updateFind(jump) {
  const q = $('#find').value;
  findHits = [];
  if (q.trim().length >= 2) {
    const needle = q.toLowerCase();
    lines.forEach((l, i) => {
      const low = l.toLowerCase();
      let at = low.indexOf(needle);
      while (at >= 0 && findHits.length < 2000) { findHits.push({ line: i, from: at, to: at + q.length }); at = low.indexOf(needle, at + q.length); }
    });
  }
  if (!findHits.length) findAt = -1;
  else if (jump) findAt = (findAt + 1) % findHits.length;
  else findAt = 0;
  $('#find-count').textContent = q.trim().length < 2 ? '' : findHits.length ? `${findAt + 1} of ${findHits.length}` : 'No matches';
  renderSource();
  if (findAt >= 0) {
    scrollToLine(findHits[findAt].line);
    $(`.mk.find[data-hit="${findAt}"]`)?.classList.add('current');
  }
}

// ---------- summary ----------

function summaryText() {
  const m = model;
  if (!m || m.status !== 'ok') return '';
  const out = [
    `Verdict: ${m.verdict.label}`,
    `From: ${m.from.raw || '-'}`,
    `Subject: ${m.subject || '-'}`,
    `Sent: ${formatTime(m.date)}`,
    `SPF: ${RESULT_LABEL[m.spf.result]} | DKIM: ${RESULT_LABEL[m.dkim.result]}${m.dkim.domain ? ` (${m.dkim.domain})` : ''} | DMARC: ${RESULT_LABEL[m.dmarc.result]}${m.dmarc.policy ? ` (p=${m.dmarc.policy})` : ''}`,
  ];
  if (m.replyTo.email) out.push(`Reply-To: ${m.replyTo.email}`);
  if (m.attachments.length) out.push(`Attachments: ${m.attachments.map((a) => a.name).join(', ')}`);
  if ($('#route-sum').textContent) out.push(`Route: ${$('#route-sum').textContent}`);
  const tag = { ok: 'OK', warn: 'CHECK', bad: 'DANGER', info: 'INFO' };
  out.push('', 'Findings:', ...m.checks.map((c, i) => `- [${tag[c.level]}] ${c.title}: ${c.detail} (${sourceLabel(targets[i])})`));
  return out.join('\n');
}

// ---------- events ----------

let timer;
let pasted = false;
const raw = $('#raw');
raw.addEventListener('paste', () => { pasted = true; });
raw.addEventListener('input', () => {
  $('#note').textContent = '';
  clearTimeout(timer);
  timer = setTimeout(() => {
    run();
    if (pasted && model.status === 'ok') setMode('read', { animate: true });
    pasted = false;
  }, 200);
});

$('#edit').addEventListener('click', () => { setMode('edit'); raw.focus(); });
$('#annotate').addEventListener('click', () => { setMode('read', { animate: true }); $('#lines').focus({ preventScroll: true }); });

$('#tz').addEventListener('change', (e) => {
  zone = e.target.value;
  try { localStorage.setItem('unfold-tz', zone); } catch { /* storage blocked */ }
  const keep = selected;
  render();
  selected = keep;
  applySelection(false);
});

document.addEventListener('click', (e) => {
  const target = e.target.closest('[data-target]');
  if (target) { select(target.dataset.target); return; }
  const mark = e.target.closest('.mk[data-key]');
  if (mark) {
    select(mark.dataset.key, { scrollSource: false });
    const btn = $(`[data-target="${mark.dataset.key}"]`);
    if (btn && selected) {
      btn.scrollIntoView({ block: 'nearest', behavior: reduceMotion.matches ? 'auto' : 'smooth' });
      btn.focus({ preventScroll: true });
    }
    return;
  }
  const more = e.target.closest('.unfold-run');
  if (more) { expanded.add(Number(more.dataset.run)); renderSource(); return; }
  const row = e.target.closest('#lines .ln[data-line]');
  if (row && !window.getSelection()?.toString()) {
    const i = headerAtLine(Number(row.dataset.line));
    if (i >= 0) select(`h${i}`, { scrollSource: false });
  }
});

// Up and down arrows in the source step from header to header.
$('#lines').addEventListener('keydown', (e) => {
  if (!model?.headers || (e.key !== 'ArrowDown' && e.key !== 'ArrowUp')) return;
  e.preventDefault();
  const current = selected && /^h\d+$/.test(selected) ? Number(selected.slice(1)) : (e.key === 'ArrowDown' ? -1 : model.headers.length);
  const next = Math.min(model.headers.length - 1, Math.max(0, current + (e.key === 'ArrowDown' ? 1 : -1)));
  select(`h${next}`, { toggle: false });
});

$('#find').addEventListener('input', () => updateFind(false));
$('#find').addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); updateFind(true); } });
document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && selected) { selected = null; applySelection(false); } });

$('#sample-safe').addEventListener('click', () => load(SAFE_SAMPLE, 'Fictional sample: a booking enquiry that passes every check.'));
$('#sample-phish').addEventListener('click', () => load(PHISHING_SAMPLE, 'Fictional sample: a phishing message. Select a red finding to see its line.'));
$('#sample-ms').addEventListener('click', () => load(MICROSOFT_SAMPLE, 'Fictional sample: phishing caught by Microsoft 365. Select a line to see what its header means.'));
$('#clear').addEventListener('click', () => { load('', '', { read: false }); raw.focus(); });

function readFile(file) {
  if (!file) return;
  setVerdict('none', 'Reading file', file.name);
  const reader = new FileReader();
  reader.onload = () => load(String(reader.result), `Opened ${file.name}`);
  reader.onerror = () => { model = null; render(); setVerdict('none', 'Could not read that file', 'Save the message as .eml, or copy the raw text and paste it instead.'); };
  reader.readAsText(file);
}
$('#file').addEventListener('change', (e) => { readFile(e.target.files[0]); e.target.value = ''; });

const pane = $('#source-pane');
pane.addEventListener('dragover', (e) => { if (e.dataTransfer.types.includes('Files')) { e.preventDefault(); pane.classList.add('dragging'); } });
pane.addEventListener('dragleave', (e) => { if (!pane.contains(e.relatedTarget)) pane.classList.remove('dragging'); });
pane.addEventListener('drop', (e) => {
  pane.classList.remove('dragging');
  if (!e.dataTransfer.files.length) return;
  e.preventDefault();
  readFile(e.dataTransfer.files[0]);
});

$('#copy').addEventListener('click', async () => {
  const status = $('#copy-status');
  try { await navigator.clipboard.writeText(summaryText()); status.textContent = 'Copied'; }
  catch { status.textContent = 'Copy is blocked in this browser. Select the findings and copy them by hand.'; }
  setTimeout(() => { status.textContent = ''; }, 2500);
});

load(PHISHING_SAMPLE, 'Fictional sample. Paste your own headers, or select a finding to see its line.');
