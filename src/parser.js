import { parseMicrosoft, microsoftChecks } from './microsoft.js';

// Pure parsing and checks. No DOM access, so it runs in the browser and in Node tests.
// Pass a `toDoc(html)` function (DOMParser in the browser) for better link extraction;
// without it, a regex fallback reads <a href> tags.

const START = /^(Delivered-To|Received|Return-Path|X-Received|ARC-Seal|X-Forwarded-Encrypted|X-Forwarded-To|X-Google-Smtp-Source|X-Gm-Message-State|Authentication-Results|DKIM-Signature|MIME-Version):/im;
const HEADER_LINE = /^([A-Za-z][A-Za-z0-9-]{0,70}):[ \t]?(.*)$/;

const reEsc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

// Splits a block at the first blank line into headers and body.
function splitHeadBody(t) {
  if (/^[ \t]*\n/.test(t)) return { head: '', rest: t.replace(/^[ \t]*\n/, '') };
  const i = t.search(/\n[ \t]*\n/);
  return i < 0 ? { head: t, rest: '' } : { head: t.slice(0, i), rest: t.slice(i).replace(/^\n[ \t]*\n/, '') };
}

// Copying from some mail clients strips the leading whitespace that marks folded lines.
// When no line is indented, treat any line that does not look like "Name: value" as a continuation.
// Each header keeps `start` and `end`, its first and last line inside `block`, so the UI can point back at the source.
export function parseHeaders(block) {
  const lines = block.split('\n');
  const strict = lines.some((l) => /^[ \t]+\S/.test(l));
  const out = [];
  lines.forEach((line, i) => {
    let m = HEADER_LINE.exec(line);
    if (m && !strict && !/^[A-Za-z0-9-]+:([ \t]|$)/.test(line)) m = null;
    const continued = strict ? /^[ \t]/.test(line) : !m;
    if (!continued && m) out.push({ name: m[1], value: m[2], start: i, end: i });
    else if (out.length && line.trim()) { const last = out[out.length - 1]; last.value += ' ' + line.trim(); last.end = i; }
  });
  for (const h of out) h.value = h.value.replace(/\s+/g, ' ').trim();
  return out;
}

const lookup = (headers) => ({
  all: (n) => headers.filter((h) => h.name.toLowerCase() === n.toLowerCase()).map((h) => h.value),
  get(n) { return this.all(n)[0] || ''; },
});

// ---------- decoding ----------

const latin1Bytes = (s) => { const b = new Uint8Array(s.length); for (let i = 0; i < s.length; i++) b[i] = s.charCodeAt(i) & 255; return b; };
function decodeBytes(bytes, charset) {
  let dec;
  try { dec = new TextDecoder((charset || 'utf-8').trim()); } catch { dec = new TextDecoder('utf-8'); }
  return dec.decode(bytes);
}
function qpBytes(s, inHeader) {
  if (inHeader) s = s.replace(/_/g, ' ');
  s = s.replace(/=[ \t]*\n/g, '');
  const out = [];
  const enc = new TextEncoder();
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === '=' && /^[0-9A-Fa-f]{2}$/.test(s.substr(i + 1, 2))) { out.push(parseInt(s.substr(i + 1, 2), 16)); i += 2; }
    else { const k = s.charCodeAt(i); if (k < 128) out.push(k); else out.push(...enc.encode(c)); }
  }
  return new Uint8Array(out);
}
function b64Bytes(s) {
  try { return latin1Bytes(atob(s.replace(/[^A-Za-z0-9+/=]/g, ''))); } catch { return new Uint8Array(); }
}
// RFC 2047 encoded words, e.g. =?utf-8?Q?M=C3=A4rz?=
export const decodeWords = (s) => String(s || '')
  .replace(/(=\?[^?]+\?[BbQq]\?[^?]*\?=)\s+(?==\?)/g, '$1')
  .replace(/=\?([^?*]+)(?:\*[^?]*)?\?([BbQq])\?([^?]*)\?=/g, (_, cs, e, t) => decodeBytes(e.toUpperCase() === 'B' ? b64Bytes(t) : qpBytes(t, true), cs));

function param(value, key) {
  const m = new RegExp('(?:^|;)\\s*' + key + '\\*?=\\s*("([^"]*)"|[^;\\s]+)', 'i').exec(value || '');
  if (!m) return '';
  let v = (m[2] ?? m[1]).replace(/^"|"$/g, '');
  // RFC 2231: utf-8''file%20name.pdf
  if (/^[\w-]+'[\w-]*'/.test(v)) { try { v = decodeURIComponent(v.replace(/^[\w-]+'[\w-]*'/, '')); } catch { /* keep raw */ } }
  return v;
}

// ---------- addresses and domains ----------

const EMAIL = /[A-Za-z0-9._%+'-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
export const emails = (s) => (String(s || '').match(EMAIL) || []).map((x) => x.toLowerCase());
export const domainOf = (e) => (e || '').split('@').pop().toLowerCase().replace(/[>.\s]+$/, '');
// Small list of two-part public suffixes. Enough for comparing sender domains, not a full PSL.
const SECOND_LEVEL = new Set(['co.id', 'ac.id', 'or.id', 'go.id', 'web.id', 'my.id', 'biz.id', 'sch.id', 'co.uk', 'org.uk', 'ac.uk', 'com.au', 'net.au', 'org.au', 'co.jp', 'com.vn', 'net.vn', 'co.th', 'in.th', 'or.th', 'com.sg', 'com.my', 'co.nz', 'com.br', 'co.za', 'com.cn', 'com.hk', 'co.kr', 'co.in', 'com.ph', 'com.tw']);
export function orgDomain(d) {
  const p = (d || '').toLowerCase().replace(/\.$/, '').split('.').filter(Boolean);
  if (p.length <= 2) return p.join('.');
  const last2 = p.slice(-2).join('.');
  return SECOND_LEVEL.has(last2) ? p.slice(-3).join('.') : last2;
}
function address(v) {
  const s = decodeWords(v);
  const email = emails(s)[0] || '';
  const name = s.replace(/<[^>]*>/g, '').replace(email, '').replace(/["']/g, '').trim();
  return { raw: s, email, name };
}

// ---------- dates ----------

const MONTHS = { jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5, jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11 };
const ZONES = { UT: 0, UTC: 0, GMT: 0, Z: 0, EST: -300, EDT: -240, CST: -360, CDT: -300, MST: -420, MDT: -360, PST: -480, PDT: -420 };
export function parseDate(s) {
  if (!s) return null;
  s = s.replace(/\([^)]*\)/g, ' ');
  const m = /(\d{1,2})\s+([A-Za-z]{3})[a-z]*\.?\s+(\d{2,4})\s+(\d{1,2}):(\d{2})(?::(\d{2}))?(?:\.\d+)?\s*([+-]\d{4}|[A-Z]{1,4})?/.exec(s);
  if (!m) { const t = Date.parse(s); return isNaN(t) ? null : t; }
  let y = +m[3];
  if (y < 100) y += y < 50 ? 2000 : 1900;
  const mo = MONTHS[m[2].toLowerCase()];
  if (mo == null) return null;
  const z = m[7] || '';
  const offset = /^[+-]\d{4}$/.test(z) ? (z[0] === '-' ? -1 : 1) * (+z.slice(1, 3) * 60 + +z.slice(3)) : (ZONES[z] ?? 0);
  return Date.UTC(y, mo, +m[1], +m[4], +m[5], +(m[6] || 0)) - offset * 60000;
}

export function duration(ms) {
  if (ms == null || isNaN(ms)) return '-';
  const sign = ms < 0 ? '-' : '';
  let s = Math.round(Math.abs(ms) / 1000);
  if (s < 1) return '<1 s';
  const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
  s %= 60;
  if (d) return `${sign}${d} d ${h} h`;
  if (h) return `${sign}${h} h ${m} min`;
  if (m) return `${sign}${m} min${s ? ` ${s} s` : ''}`;
  return `${sign}${s} s`;
}

// ---------- Received hops ----------

// Google's internal relays name themselves with an IPv6-like id instead of a hostname.
export const INTERNAL_ID = /^[0-9a-f]{1,4}(:[0-9a-f]{0,4}){2,}$/i;

function parseHop(v) {
  const semi = v.lastIndexOf(';');
  const datePart = semi >= 0 ? v.slice(semi + 1) : '';
  const body = semi >= 0 ? v.slice(0, semi) : v;
  const grab = (re) => { const m = re.exec(body); return m ? m[1] : ''; };
  // Take the IP only from the "from" clause, so the receiving server's own IP is not mistaken for the sender's.
  const fromAt = /\bfrom\s/i.exec(body), byAt = /(^|\s)by\s/i.exec(body);
  const fromClause = fromAt ? body.slice(fromAt.index, byAt && byAt.index > fromAt.index ? byAt.index : undefined) : '';
  // "from [HELO] (rdns [real IP])": the bracket inside the parentheses is the IP the server saw; the first one is only claimed.
  const bracketIp = /\[(?:IPv6:)?(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F]*:[0-9a-fA-F:.]+)\]/;
  const seen = (/\(([^)]*)\)/.exec(fromClause) || [])[1] || '';
  // Microsoft writes the IP in plain parentheses: "from host (198.51.100.7) by ...".
  const ip = bracketIp.exec(seen) || bracketIp.exec(fromClause) || /\b(\d{1,3}(?:\.\d{1,3}){3})\b/.exec(fromClause) || /\(([0-9a-f]{1,4}(?::[0-9a-f]{0,4}){2,})\)/i.exec(fromClause);
  return {
    from: grab(/\bfrom\s+([^\s()]+)/i),
    by: grab(/(?:^|\s)by\s+([^\s()]+)/i),
    with: grab(/\bwith\s+([^\s();]+)/i),
    for: grab(/\bfor\s+<?([^>\s;]+@[^>\s;]+)>?/i),
    ip: ip ? ip[1] : '',
    time: parseDate(datePart),
  };
}

// ---------- Authentication-Results ----------

function parseAuth(v) {
  const r = {};
  const re = /\b(spf|dkim|dmarc|arc|compauth)=([a-z]+)([^;]*)/gi;
  let m;
  while ((m = re.exec(v || ''))) {
    const key = m[1].toLowerCase(), rest = m[3];
    const f = (x) => (x.exec(rest) || [])[1] || '';
    let d = f(/header\.(?:d|i)=@?([^\s;]+)/i);
    if (d.includes('@')) d = domainOf(d);
    (r[key] = r[key] || []).push({
      result: m[2].toLowerCase(),
      domain: d,
      mailFrom: f(/smtp\.mailfrom=([^\s;]+)/i),
      headerFrom: f(/header\.from=([^\s;]+)/i),
      policy: f(/\bp=([a-z]+)/i).toLowerCase(),
      action: f(/\baction=([a-z.]+)/i).toLowerCase(),
      reason: f(/\breason=(\d+)/i),
      ip: f(/designates?\s+([0-9a-f.:]+)/i) || f(/sender IP is\s+([0-9a-f.:]+)/i),
    });
  }
  return r;
}

// ---------- MIME body ----------

function walkMime(headers, body, depth, out) {
  const h = lookup(headers);
  const ct = h.get('Content-Type') || 'text/plain';
  const type = ct.split(';')[0].trim().toLowerCase();
  const te = h.get('Content-Transfer-Encoding').toLowerCase().trim();
  const cd = h.get('Content-Disposition');
  const charset = param(ct, 'charset');

  if (type.startsWith('multipart/') && depth < 8) {
    const b = param(ct, 'boundary');
    if (!b) return;
    const close = body.search(new RegExp('^--' + reEsc(b) + '--', 'm'));
    if (close >= 0) body = body.slice(0, close);
    body.split(new RegExp('^--' + reEsc(b) + '[ \\t]*$', 'm')).slice(1).forEach((part) => {
      part = part.replace(/^\n/, '');
      if (!part.trim()) return;
      const s = splitHeadBody(part);
      walkMime(parseHeaders(s.head), s.rest, depth + 1, out);
    });
    return;
  }
  if (type === 'message/rfc822') {
    const s = splitHeadBody(body);
    out.attachments.push({ name: (decodeWords(lookup(parseHeaders(s.head)).get('Subject')) || 'message') + '.eml', type, size: body.length, inline: false });
    return;
  }
  const name = decodeWords(param(cd, 'filename') || param(ct, 'name'));
  const isAttachment = /^\s*attachment/i.test(cd) || (!!name && !/^text\//.test(type));
  if (!isAttachment && (type === 'text/plain' || type === 'text/html')) {
    const text = te === 'base64' ? decodeBytes(b64Bytes(body), charset) : te === 'quoted-printable' ? decodeBytes(qpBytes(body), charset) : body;
    out[type === 'text/html' ? 'html' : 'text'].push(text);
    return;
  }
  const size = te === 'base64' ? Math.floor((body.replace(/\s/g, '').length * 3) / 4) : body.length;
  out.attachments.push({ name: name || 'Unnamed file', type, size, inline: !!h.get('Content-ID') && !/^\s*attachment/i.test(cd) });
}

// ---------- links and attachments ----------

const SHORTENERS = new Set(['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'rebrand.ly', 'cutt.ly', 's.id', 'shorturl.at', 'rb.gy', 'tiny.cc', 'lnkd.in']);
export const RISKY_FILE = /\.(exe|scr|com|pif|js|jse|vbs|vbe|wsf|bat|cmd|ps1|msi|msix|iso|img|vhdx?|lnk|hta|html?|shtml|xhtml|svg|jar|reg|appx)$/i;
export const CHECK_FILE = /\.(zip|rar|7z|gz|tgz|ace|cab|docm|xlsm|pptm|xlam|one|xll)$/i;
export const DOUBLE_EXT = /\.(pdf|docx?|xlsx?|jpe?g|png|txt)\.[a-z0-9]{2,5}$/i;
export const fileRisk = (name) => (DOUBLE_EXT.test(name) || RISKY_FILE.test(name) ? 'bad' : CHECK_FILE.test(name) ? 'warn' : '');

const hostOf = (u) => { try { return new URL(u).hostname.toLowerCase().replace(/^\[|\]$/g, ''); } catch { return ''; } };
const stripTags = (h) => h.replace(/<(script|style)[\s\S]*?<\/\1>/gi, '').replace(/<br\s*\/?>|<\/p>|<\/div>|<\/tr>|<\/li>/gi, '\n').replace(/<[^>]+>/g, '')
  .replace(/&nbsp;/g, ' ').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'");

function anchorsFromHtml(html, toDoc) {
  const doc = toDoc ? toDoc(html) : null;
  if (doc) return [...doc.querySelectorAll('a[href]')].map((a) => [a.getAttribute('href'), a.textContent]);
  return [...html.matchAll(/<a\b[^>]*?href\s*=\s*["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi)].map((m) => [m[1], stripTags(m[2])]);
}

function collectLinks(html, text, toDoc) {
  const seen = new Map();
  const add = (href, label) => {
    href = (href || '').trim();
    if (!href || /^(cid:|#)/i.test(href)) return;
    if (!seen.has(href)) seen.set(href, { href, text: (label || '').trim().replace(/\s+/g, ' ').slice(0, 140) });
  };
  html.forEach((h) => anchorsFromHtml(h, toDoc).forEach(([href, label]) => add(href, label)));
  text.forEach((t) => (t.match(/https?:\/\/[^\s<>"')\]]+/g) || []).forEach((u) => add(u, '')));

  return [...seen.values()].map((l) => {
    const flags = [];
    if (/^mailto:/i.test(l.href)) return { ...l, host: domainOf(l.href.slice(7).split('?')[0]), flags };
    const host = hostOf(l.href);
    if (/^javascript:/i.test(l.href)) flags.push(['bad', 'Runs a script']);
    else if (!host || host.split('.').filter(Boolean).length < 2) flags.push(['info', 'Broken URL']);
    else {
      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':')) flags.push(['bad', 'Points to an IP address']);
      if (/(^|\.)xn--/.test(host)) flags.push(['warn', 'Punycode domain, check for lookalike letters']);
      if (SHORTENERS.has(host)) flags.push(['warn', 'Short link hides the destination']);
      const shown = /(?:https?:\/\/)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?=[/\s:?#]|$)/i.exec(l.text);
      if (shown && /\.|https?:/.test(l.text) && !l.text.includes('@')) {
        const shownHost = shown[1].toLowerCase();
        if (orgDomain(shownHost) !== orgDomain(host)) flags.push(['bad', `Text shows ${shownHost}, link goes to ${host}`]);
      }
    }
    return { ...l, host, flags };
  });
}

// ---------- main ----------

export const RESULT_LABEL = { pass: 'Pass', fail: 'Fail', softfail: 'Softfail', neutral: 'Neutral', none: 'None', temperror: 'Temp error', permerror: 'Perm error', policy: 'Policy', '': 'Not recorded' };
export const resultLevel = (r) => (r === 'pass' ? 'ok' : /^(fail|permerror)$/.test(r) ? 'bad' : 'warn');

export function analyze(input, toDoc) {
  let raw = String(input || '').replace(/\r\n?/g, '\n');
  if (!raw.trim()) return { status: 'empty' };
  // Skip anything pasted above the raw headers, such as the summary table on Gmail's Show original page.
  let start = raw.search(START);
  if (start < 0) { const m = /^[A-Za-z][A-Za-z0-9-]{0,70}:[ \t]/m.exec(raw); start = m ? m.index : 0; }
  const lineOffset = raw.slice(0, start).split('\n').length - 1;
  raw = raw.slice(start);

  const top = splitHeadBody(raw);
  const headers = parseHeaders(top.head);
  if (!headers.length) return { status: 'unreadable' };
  // Line numbers below are 0-based and count from the top of the text the user pasted.
  for (const x of headers) { x.start += lineOffset; x.end += lineOffset; }
  const headLines = top.head ? top.head.split('\n').length : 0;
  const bodyLine = lineOffset + headLines + 1;
  const h = lookup(headers);
  const indexOf = (n) => headers.findIndex((x) => x.name.toLowerCase() === n.toLowerCase());
  const indexesOf = (n) => headers.flatMap((x, i) => (x.name.toLowerCase() === n.toLowerCase() ? [i] : []));

  const from = address(h.get('From'));
  const replyTo = address(h.get('Reply-To'));
  const returnPath = emails(h.get('Return-Path'))[0] || '';
  const to = emails(h.all('To').join(','));
  const cc = emails(h.all('Cc').join(','));
  // Received headers are stacked newest first. Reverse them to read the trip in order.
  const hops = indexesOf('Received').map((i) => ({ ...parseHop(headers[i].value), header: i })).reverse();
  const recipients = [...new Set([
    ...h.all('Delivered-To').flatMap(emails),
    ...h.all('X-Original-To').flatMap(emails),
    ...hops.map((x) => x.for).filter(Boolean).map((x) => x.toLowerCase()),
  ])];

  // The topmost Authentication-Results is written by your own mail server, so it is the one to trust.
  let authIndex = indexOf('Authentication-Results');
  if (authIndex < 0) authIndex = indexesOf('ARC-Authentication-Results').slice(-1)[0] ?? -1;
  const auth = parseAuth(authIndex >= 0 ? headers[authIndex].value : '');
  const receivedSpf = h.get('Received-SPF');
  const spf = (auth.spf || [])[0] || (receivedSpf
    ? { result: receivedSpf.split(/\s/)[0].toLowerCase(), ip: (/client-ip=([0-9a-f.:]+)/i.exec(receivedSpf) || [])[1] || '', mailFrom: (/envelope-from=<?([^>;\s]+)/i.exec(receivedSpf) || [])[1] || returnPath, domain: '' }
    : { result: '' });
  const dkimAll = auth.dkim || [];
  const dkim = dkimAll.find((x) => x.result === 'pass') || dkimAll[0] || { result: '' };
  const dmarc = (auth.dmarc || [])[0] || { result: '' };
  const signatures = h.all('DKIM-Signature').map((v) => ({ domain: (/\bd=([^;\s]+)/.exec(v) || [])[1] || '', selector: (/\bs=([^;\s]+)/.exec(v) || [])[1] || '' }));

  const parts = { text: [], html: [], attachments: [] };
  walkMime(headers, top.rest, 0, parts);
  const links = collectLinks(parts.html, parts.text, toDoc);
  let preview = parts.text[0] || '';
  if (!preview && parts.html[0]) {
    const doc = toDoc ? toDoc(parts.html[0]) : null;
    preview = doc ? doc.body.textContent : stripTags(parts.html[0]);
    preview = preview.replace(/\n\s*\n\s*\n+/g, '\n\n');
  }

  const m = {
    status: 'ok', lineOffset, bodyLine, authIndex, spfIndex: (auth.spf || []).length ? authIndex : indexOf('Received-SPF'),
    indexOf, indexesOf, headers, from, replyTo, returnPath, to, cc, recipients, hops,
    spf, dkim, dkimAll, dmarc, signatures, attachments: parts.attachments, links, preview: preview.trim(),
    subject: decodeWords(h.get('Subject')),
    date: parseDate(h.get('Date')),
    messageId: h.get('Message-ID'),
    mailer: h.get('X-Mailer') || h.get('User-Agent'),
    language: h.get('Content-Language'),
    list: h.get('List-Id') || h.get('X-BeenThere').split(';')[0] || (h.get('X-Google-Group-Id') ? 'Google Group' : ''),
    spamFlag: `${h.get('X-Spam-Flag')} ${h.get('X-Spam-Status')}`.trim(),
    compauth: (auth.compauth || [])[0] || null,
    microsoft: parseMicrosoft(headers, indexOf),
  };
  m.checks = runChecks(m);
  m.verdict = verdict(m.checks);
  return m;
}

// Every finding carries `refs`: where in the pasted text it came from.
// { header: i, text } points at header i (and the substring to mark inside it);
// { body: true, text } points at the first place `text` appears in the message body.
function runChecks(m) {
  const list = [];
  const add = (level, title, detail, refs = []) => list.push({ level, title, detail, refs: refs.filter((r) => r.body || r.header >= 0) });
  const at = (header, text) => ({ header, text });
  const fromOrg = orgDomain(domainOf(m.from.email));
  const authRef = (key, value) => at(m.authIndex, `${key}=${value}`);

  const s = m.spf;
  const spfRef = m.spfIndex === m.authIndex ? authRef('spf', s.result) : at(m.spfIndex, s.result);
  if (s.result === 'pass') add('ok', 'SPF passed', `Server ${s.ip || ''} is allowed to send for ${domainOf(s.mailFrom) || 'the sender domain'}.`.replace('  ', ' '), [spfRef]);
  else if (s.result) add(resultLevel(s.result), `SPF: ${RESULT_LABEL[s.result] || s.result}`, `Server ${s.ip || 'that sent this'} is not listed as an approved sender for ${domainOf(s.mailFrom) || 'this domain'}.`, [spfRef]);
  else add('info', 'No SPF result', 'These headers carry no SPF result. They may come from the sender side only.');

  const k = m.dkim;
  const sigRefs = m.indexesOf('DKIM-Signature').map((i) => at(i, 'd='));
  if (k.result === 'pass') {
    if (fromOrg && orgDomain(k.domain) !== fromOrg) add('info', 'DKIM passed for another domain', `Signed by ${k.domain}, not ${fromOrg}. Common for bulk mail services.`, [authRef('dkim', 'pass')]);
    else add('ok', 'DKIM passed', `Content and key headers are unchanged since ${k.domain} signed them.`, [authRef('dkim', 'pass')]);
  } else if (k.result) add(resultLevel(k.result), `DKIM: ${RESULT_LABEL[k.result] || k.result}`, m.signatures.length ? 'A signature exists but does not verify.' : 'The message is not signed.', [authRef('dkim', k.result), ...sigRefs]);
  else add(m.signatures.length ? 'info' : 'warn', 'No DKIM result', m.signatures.length ? `Signed by ${m.signatures.map((x) => x.domain).join(', ')}, but no result was recorded.` : 'The message has no DKIM signature.', sigRefs);

  const d = m.dmarc;
  if (d.result === 'pass') {
    add('ok', 'DMARC passed', 'The From domain matches the SPF or DKIM result.', [authRef('dmarc', 'pass')]);
    if (d.policy === 'none') add('info', 'DMARC policy is p=none', `${d.headerFrom || fromOrg} does not ask receivers to reject failures. Spoofed mail using this domain can still arrive, so check SPF and DKIM on every message from them.`, [at(m.authIndex, 'p=none')]);
  } else if (d.result) add(resultLevel(d.result), `DMARC: ${RESULT_LABEL[d.result] || d.result}`, d.result === 'fail' ? `From claims ${d.headerFrom || fromOrg}, but neither SPF nor DKIM matches that domain.` : 'DMARC did not return a pass.', [authRef('dmarc', d.result), at(m.indexOf('From'), m.from.email)]);
  else add('info', 'No DMARC result', 'These headers carry no DMARC result.');

  if (m.from.name.includes('@')) {
    const named = emails(m.from.name)[0];
    if (named && orgDomain(domainOf(named)) !== fromOrg) add('bad', 'Display name impersonation', `The display name contains ${named}, but the real address is ${m.from.email}.`, [at(m.indexOf('From'), named)]);
  }
  if (m.replyTo.email && orgDomain(domainOf(m.replyTo.email)) !== fromOrg) add('warn', 'Replies go to another domain', `Reply sends to ${m.replyTo.email}, not ${m.from.email}.`, [at(m.indexOf('Reply-To'), m.replyTo.email), at(m.indexOf('From'), m.from.email)]);
  if (m.returnPath && fromOrg && orgDomain(domainOf(m.returnPath)) !== fromOrg) add('info', 'Return-Path uses another domain', `Bounces go to ${m.returnPath}. Normal for newsletter and CRM tools.`, [at(m.indexOf('Return-Path'), m.returnPath)]);

  const visible = new Set([...m.to, ...m.cc]);
  const hidden = m.recipients.filter((x) => !visible.has(x));
  const recipientRefs = (who) => [...m.indexesOf('Delivered-To'), ...m.indexesOf('X-Original-To'), ...m.hops.filter((x) => x.for && who.includes(x.for.toLowerCase())).map((x) => x.header)]
    .flatMap((i) => who.map((w) => at(i, w)));
  if (hidden.length && visible.size) add('info', 'You are not in To or Cc', `${hidden.join(', ')} received it by Bcc, forward, or mailing list. Original To: ${m.to.join(', ') || '-'}.`, [at(m.indexOf('To'), m.to[0]), ...recipientRefs(hidden)]);
  if (!visible.size) add('info', 'To is empty', 'Recipients are hidden. Typical of bulk mail.', [at(m.indexOf('To'))]);
  if (m.list) add('info', 'Sent through a list or group', m.list, ['List-Id', 'X-BeenThere', 'Mailing-list', 'X-Google-Group-Id'].map((n) => at(m.indexOf(n))));
  if (/^yes\b|\byes\b/i.test(m.spamFlag)) add('warn', 'Marked as spam', `A spam filter flagged this message: ${m.spamFlag.slice(0, 120)}`, [at(m.indexOf('X-Spam-Flag'), 'yes'), at(m.indexOf('X-Spam-Status'), 'yes')]);

  const linkRef = (l) => ({ body: true, text: l.href, fallback: l.host });
  m.links.filter((l) => l.flags.some((f) => f[0] === 'bad'))
    .forEach((l) => add('bad', 'Dangerous link', l.flags.filter((f) => f[0] === 'bad').map((f) => f[1]).join('. ') + '.', [linkRef(l)]));
  const toCheck = m.links.filter((l) => l.flags.some((f) => f[0] === 'warn'));
  if (toCheck.length) add('warn', toCheck.length === 1 ? '1 link needs a look' : `${toCheck.length} links need a look`, toCheck.map((l) => l.host).join(', '), toCheck.map(linkRef));

  m.attachments.forEach((a) => {
    const ref = [{ body: true, text: a.name }];
    if (DOUBLE_EXT.test(a.name)) add('bad', 'Double file extension', `${a.name} poses as a document.`, ref);
    else if (RISKY_FILE.test(a.name)) add('bad', 'Risky attachment', `${a.name} can run code or open a fake sign-in page.`, ref);
    else if (CHECK_FILE.test(a.name)) add('warn', 'Check this attachment', `${a.name} can hide macros or other files.`, ref);
  });

  const timed = m.hops.filter((x) => x.time != null);
  if (m.date != null && timed.length && Math.abs(timed[0].time - m.date) > 864e5) add('warn', 'Odd send date', `The Date header is ${duration(timed[0].time - m.date)} away from the first server stamp.`, [at(m.indexOf('Date')), at(timed[0].header)]);
  for (let i = 1; i < timed.length; i++) {
    const gap = timed[i].time - timed[i - 1].time;
    if (gap > 36e5) { add('info', 'Delivery was delayed', `${duration(gap)} at ${timed[i - 1].by || 'the previous server'}.`, [at(timed[i - 1].header), at(timed[i].header)]); break; }
  }

  microsoftChecks(m, add, at);

  const order = { bad: 0, warn: 1, ok: 2, info: 3 };
  return list.sort((a, b) => order[a.level] - order[b.level]);
}

export function verdict(checks) {
  if (checks.some((c) => c.level === 'bad')) return { level: 'bad', label: 'Suspicious' };
  if (checks.some((c) => c.level === 'warn')) return { level: 'warn', label: 'Needs a look' };
  return { level: 'ok', label: 'All checks passed' };
}
