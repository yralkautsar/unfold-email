import { analyze, duration, INTERNAL_ID, RESULT_LABEL, resultLevel, domainOf, fileRisk } from './parser.js';
import { SAFE_SAMPLE, PHISHING_SAMPLE } from './samples.js';

const $ = (s) => document.querySelector(s);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const toDoc = (html) => { try { return new DOMParser().parseFromString(html, 'text/html'); } catch { return null; } };

// ---------- time zone ----------

const ZONES = ['Asia/Makassar', 'Asia/Jakarta', 'Asia/Jayapura', 'Asia/Bangkok', 'Asia/Ho_Chi_Minh', 'Asia/Singapore', 'Australia/Sydney', 'Europe/Berlin', 'Europe/London', 'America/New_York', 'America/Los_Angeles', 'UTC'];
const localZone = Intl.DateTimeFormat().resolvedOptions().timeZone;
if (!ZONES.includes(localZone)) ZONES.unshift(localZone);
let zone = localZone;
try { const saved = localStorage.getItem('header-reader-tz'); if (saved && ZONES.includes(saved)) zone = saved; } catch { /* storage blocked */ }

const offsetName = (tz) => {
  try { return new Intl.DateTimeFormat('en', { timeZone: tz, timeZoneName: 'shortOffset' }).formatToParts(new Date()).find((p) => p.type === 'timeZoneName')?.value || ''; } catch { return ''; }
};
const city = (tz) => (tz === 'UTC' ? 'UTC' : tz.split('/').pop().replace(/_/g, ' '));
$('#tz').innerHTML = ZONES.map((z) => `<option value="${esc(z)}">${esc(z === 'UTC' ? 'UTC' : `${city(z)} (${offsetName(z)})`)}</option>`).join('');
$('#tz').value = zone;

const formatTime = (t) => {
  if (t == null) return 'No time recorded';
  const s = new Intl.DateTimeFormat('en-GB', { timeZone: zone, weekday: 'short', day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false }).format(t);
  return `${s} ${zone === 'UTC' ? 'UTC' : offsetName(zone)}`;
};
const waitClass = (g) => (g == null ? '' : g < 0 ? 'skew' : g > 36e5 ? 'stuck' : g > 3e5 ? 'slow' : '');

// ---------- render ----------

let model = null;

function setVerdict(level, word, sub) {
  $('#verdict').dataset.level = level;
  $('#verdict-word').textContent = word;
  $('#verdict-sub').textContent = sub;
}

function render() {
  const m = model;
  const ready = m && m.status === 'ok';
  $('#results').hidden = !ready;
  $('#empty').hidden = ready;
  $('#copy').disabled = !ready;
  if (!m || m.status === 'empty') { setVerdict('none', 'Nothing to read yet', 'Paste headers to start.'); $('#checks').innerHTML = ''; return; }
  if (m.status === 'unreadable') { setVerdict('none', 'No headers found', 'Copy again from the first Delivered-To or Received line, down to the end of the message.'); $('#checks').innerHTML = ''; return; }

  setVerdict(m.verdict.level, m.verdict.label, `${m.from.email || 'Unknown sender'}, "${m.subject || 'No subject'}"`);
  $('#checks').innerHTML = m.checks.map((c) => `<li class="${c.level}"><b>${esc(c.title)}</b><span>${esc(c.detail)}</span></li>`).join('');

  renderRoute(m);
  renderDetails(m);
  renderAuth(m);
  renderContent(m);
  $('#all-sum').textContent = `All headers (${m.headers.length})`;
  renderAllHeaders();
}

function renderRoute(m) {
  const hops = m.hops;
  const stops = [];
  if (hops.length) {
    stops.push({ name: hops[0].from || 'Sender computer', tag: 'Origin', time: m.date, timeNote: 'written', meta: [hops[0].ip && `IP ${hops[0].ip}`, m.mailer].filter(Boolean) });
    hops.forEach((x, i) => stops.push({
      name: INTERNAL_ID.test(x.by) ? 'Internal relay' : (x.by || 'Unnamed server'),
      tag: i === hops.length - 1 ? 'Inbox' : '',
      time: x.time,
      meta: [x.from && `from ${x.from}${x.ip ? ` [${x.ip}]` : ''}`, x.with && `over ${x.with}`, x.for && `for ${x.for}`].filter(Boolean),
    }));
    let prev = null;
    for (const s of stops) { s.gap = prev != null && s.time != null ? s.time - prev : null; if (s.time != null) prev = s.time; }
  }
  $('#route').innerHTML = stops.length ? stops.map((s, i) => {
    const next = stops[i + 1];
    const cls = ['stop', i === 0 && 'first', i === stops.length - 1 && 'last', next && waitClass(next.gap)].filter(Boolean).join(' ');
    const wait = s.gap == null ? '' : s.gap < 0 ? `<span class="wait skew">clock ${esc(duration(s.gap))} off</span>` : `<span class="wait ${waitClass(s.gap)}">+${esc(duration(s.gap))}</span>`;
    return `<li class="${cls}"><span class="stop-dot" aria-hidden="true"></span>
      <div class="stop-head"><span class="stop-name">${esc(s.name)}</span>${s.tag ? `<span class="stop-tag">${esc(s.tag)}</span>` : ''}${wait}</div>
      <div class="stop-time">${esc(formatTime(s.time))}${s.timeNote ? ` <span class="muted">(${esc(s.timeNote)})</span>` : ''}</div>
      ${s.meta.length ? `<div class="stop-meta">${s.meta.map(esc).join('<br>')}</div>` : ''}</li>`;
  }).join('') : '<li class="muted">This message has no Received headers.</li>';
  const times = stops.map((s) => s.time).filter((t) => t != null);
  $('#route-sum').textContent = hops.length ? `${hops.length} ${hops.length === 1 ? 'server' : 'servers'}, ${duration(times.length > 1 ? times[times.length - 1] - times[0] : null)} in transit` : '';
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

function renderAuth(m) {
  const tile = (name, a, detail) => `<div class="${a.result ? resultLevel(a.result) : 'warn'}"><span class="auth-name">${name}</span><span class="auth-result">${esc(RESULT_LABEL[a.result] || a.result)}</span><span class="auth-detail">${esc(detail || 'No details')}</span></div>`;
  $('#auth').innerHTML =
    tile('SPF', m.spf, [domainOf(m.spf.mailFrom), m.spf.ip && `IP ${m.spf.ip}`].filter(Boolean).join(', ')) +
    tile('DKIM', m.dkim, m.dkimAll.map((x) => `${x.domain} (${x.result})`).join(', ')) +
    tile('DMARC', m.dmarc, [m.dmarc.headerFrom, m.dmarc.policy && `policy ${m.dmarc.policy}`].filter(Boolean).join(', '));
  $('#sigs').innerHTML = m.signatures.length
    ? m.signatures.map((s) => `<li><code>d=${esc(s.domain)}</code>, selector <code>${esc(s.selector)}</code></li>`).join('')
    : '<li>None</li>';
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

function renderAllHeaders() {
  if (!model || model.status !== 'ok') return;
  const q = $('#filter').value.trim().toLowerCase();
  const rows = model.headers.filter((h) => !q || `${h.name} ${h.value}`.toLowerCase().includes(q));
  $('#all tbody').innerHTML = rows.length
    ? rows.map((h) => `<tr><td>${esc(h.name)}</td><td>${esc(h.value)}</td></tr>`).join('')
    : `<tr><td colspan="2" class="muted">No header matches "${esc(q)}".</td></tr>`;
}

function summaryText() {
  const m = model;
  if (!m || m.status !== 'ok') return '';
  const lines = [
    `Verdict: ${m.verdict.label}`,
    `From: ${m.from.raw || '-'}`,
    `Subject: ${m.subject || '-'}`,
    `Sent: ${formatTime(m.date)}`,
    `SPF: ${RESULT_LABEL[m.spf.result]} | DKIM: ${RESULT_LABEL[m.dkim.result]}${m.dkim.domain ? ` (${m.dkim.domain})` : ''} | DMARC: ${RESULT_LABEL[m.dmarc.result]}${m.dmarc.policy ? ` (p=${m.dmarc.policy})` : ''}`,
  ];
  if (m.replyTo.email) lines.push(`Reply-To: ${m.replyTo.email}`);
  if (m.attachments.length) lines.push(`Attachments: ${m.attachments.map((a) => a.name).join(', ')}`);
  if ($('#route-sum').textContent) lines.push(`Route: ${$('#route-sum').textContent}`);
  const tag = { ok: 'OK', warn: 'CHECK', bad: 'DANGER', info: 'INFO' };
  lines.push('', 'Findings:', ...m.checks.map((c) => `- [${tag[c.level]}] ${c.title}: ${c.detail}`));
  return lines.join('\n');
}

// ---------- events ----------

const run = () => { model = analyze($('#raw').value, toDoc); render(); };
const load = (text, note) => { $('#raw').value = text; $('#note').textContent = note || ''; run(); };

let timer;
$('#raw').addEventListener('input', () => { $('#note').textContent = ''; clearTimeout(timer); timer = setTimeout(run, 200); });
$('#tz').addEventListener('change', (e) => {
  zone = e.target.value;
  try { localStorage.setItem('header-reader-tz', zone); } catch { /* storage blocked */ }
  render();
});
$('#filter').addEventListener('input', renderAllHeaders);
$('#sample-safe').addEventListener('click', () => load(SAFE_SAMPLE, 'Fictional sample: a booking enquiry that passes every check.'));
$('#sample-phish').addEventListener('click', () => load(PHISHING_SAMPLE, 'Fictional sample: a phishing message with SPF softfail, DMARC fail, a disguised link and an HTML attachment.'));
$('#clear').addEventListener('click', () => { load('', ''); $('#raw').focus(); });

function readFile(file) {
  if (!file) return;
  setVerdict('none', 'Reading file', file.name);
  const reader = new FileReader();
  reader.onload = () => load(String(reader.result), `Opened ${file.name}`);
  reader.onerror = () => { model = null; render(); setVerdict('none', 'Could not read that file', 'Save the message as .eml, or copy the raw text and paste it instead.'); };
  reader.readAsText(file);
}
$('#file').addEventListener('change', (e) => { readFile(e.target.files[0]); e.target.value = ''; });

const area = $('#raw');
area.addEventListener('dragover', (e) => { if (e.dataTransfer.types.includes('Files')) { e.preventDefault(); area.classList.add('dragging'); } });
area.addEventListener('dragleave', () => area.classList.remove('dragging'));
area.addEventListener('drop', (e) => {
  if (!e.dataTransfer.files.length) return;
  e.preventDefault();
  area.classList.remove('dragging');
  readFile(e.dataTransfer.files[0]);
});

$('#copy').addEventListener('click', async () => {
  const status = $('#copy-status');
  try { await navigator.clipboard.writeText(summaryText()); status.textContent = 'Copied'; }
  catch { status.textContent = 'Copy is blocked in this browser. Select the findings and copy them by hand.'; }
  setTimeout(() => { status.textContent = ''; }, 2500);
});

load(SAFE_SAMPLE, 'Fictional sample. Paste your own headers to replace it.');
