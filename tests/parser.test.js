import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { analyze, parseDate, duration, orgDomain } from '../src/parser.js';

const fixture = (name) => readFileSync(new URL(`./fixtures/${name}`, import.meta.url), 'utf8');
const titles = (m) => m.checks.map((c) => c.title);

test('safe sample passes every check', () => {
  const m = analyze(fixture('safe.eml'));
  assert.equal(m.verdict.level, 'ok');
  assert.equal(m.spf.result, 'pass');
  assert.equal(m.dkim.domain, 'reisebuero-nord.example');
  assert.equal(m.dmarc.policy, 'quarantine');
  assert.equal(m.subject, 'Group trip request März 2027');
  assert.deepEqual(m.attachments.map((a) => a.name), ['Reiseplan.pdf']);
});

test('reads Received hops oldest first, with the sender IP from the "from" clause', () => {
  const m = analyze(fixture('safe.eml'));
  assert.equal(m.hops.length, 3);
  assert.equal(m.hops[0].by, 'mail.reisebuero-nord.example');
  assert.equal(m.hops[0].ip, '198.51.100.7');
  assert.equal(m.hops[1].ip, '203.0.113.45');
  assert.equal(m.hops[1].time - m.hops[0].time, 17000);
});

test('headers copied without folding whitespace give the same result', () => {
  const a = analyze(fixture('safe.eml'));
  const b = analyze(fixture('safe-no-indent.eml'));
  assert.equal(b.headers.length, a.headers.length);
  assert.equal(b.verdict.level, a.verdict.level);
  assert.equal(b.hops.length, a.hops.length);
});

test('phishing sample is flagged', () => {
  const m = analyze(fixture('phishing.eml'));
  assert.equal(m.verdict.level, 'bad');
  assert.ok(titles(m).includes('DMARC: Fail'));
  assert.ok(titles(m).includes('Replies go to another domain'));
  assert.ok(titles(m).includes('Double file extension'));
  assert.ok(titles(m).includes('Delivery was delayed'));
  const disguised = m.links.find((l) => l.host === '198.51.100.23');
  assert.ok(disguised.flags.some((f) => f[1].startsWith('Text shows examplebank.example')));
  assert.ok(m.links.some((l) => l.host === 'bit.ly'));
});

test('text pasted above the headers is skipped', () => {
  const m = analyze('Original message\nCreated at: Mon\nFrom: someone\n\n' + fixture('safe.eml'));
  assert.equal(m.headers[0].name, 'Delivered-To');
});

test('empty and unreadable input', () => {
  assert.equal(analyze('').status, 'empty');
  assert.equal(analyze('hello there').status, 'unreadable');
});

test('date and helper parsing', () => {
  assert.equal(parseDate('Thu, 10 Dec 2026 03:25:32 -0800 (PST)'), Date.UTC(2026, 11, 10, 11, 25, 32));
  assert.equal(parseDate('Thu, 10 Dec 2026 12:19:36 +0100'), Date.UTC(2026, 11, 10, 11, 19, 36));
  assert.equal(duration(338000), '5 min 38 s');
  assert.equal(duration(16347000), '4 h 32 min');
  assert.equal(orgDomain('mail.example.co.id'), 'example.co.id');
  assert.equal(orgDomain('mx.google.com'), 'google.com');
});

test('headers keep their line range in the pasted text', () => {
  const text = 'Original message\n\n' + fixture('safe.eml');
  const lines = text.split('\n');
  const m = analyze(text);
  for (const h of m.headers) assert.ok(lines[h.start].startsWith(h.name + ':'), `${h.name} starts at its own line`);
  const received = m.headers.find((h) => h.name === 'Received' && h.value.includes('mx.google.com'));
  assert.equal(received.end - received.start, 4);
  assert.equal(lines[m.bodyLine], '--b1');
});

test('every finding points back at its source', () => {
  const m = analyze(fixture('phishing.eml'));
  const text = fixture('phishing.eml').split('\n');
  for (const c of m.checks) {
    if (/^No (SPF|DKIM|DMARC) result$/.test(c.title)) continue;
    assert.ok(c.refs.length, `${c.title} has refs`);
    for (const r of c.refs) {
      if (r.body) continue;
      const h = m.headers[r.header];
      const chunk = text.slice(h.start, h.end + 1).join('\n').toLowerCase();
      if (r.text) assert.ok(chunk.includes(r.text.toLowerCase()), `${c.title}: "${r.text}" is inside ${h.name}`);
    }
  }
  const hop = m.hops[1];
  assert.equal(m.headers[hop.header].name, 'Received');
  assert.ok(m.headers[hop.header].value.includes('vps-77'));
});

test('Microsoft 365 phishing headers are read', () => {
  const m = analyze(fixture('m365-phish.eml'));
  assert.equal(m.microsoft.cat, 'PHSH');
  assert.equal(m.microsoft.sfv, 'SPM');
  assert.equal(m.microsoft.scl, '5');
  assert.equal(m.compauth.result, 'fail');
  assert.equal(m.compauth.reason, '001');
  assert.equal(m.verdict.level, 'bad');
  assert.ok(titles(m).includes('Microsoft flagged: Phishing'));
  assert.ok(titles(m).includes('Composite authentication failed'));
  assert.ok(titles(m).includes('Microsoft safety tip 9.25'));
  assert.equal(m.hops[0].ip, '198.51.100.77');
  const lines = fixture('m365-phish.eml').split('\n');
  const cat = m.checks.find((c) => c.title === 'Microsoft flagged: Phishing').refs[0];
  const h = m.headers[cat.header];
  assert.ok(lines.slice(h.start, h.end + 1).join('\n').includes('CAT:PHSH'));
});

test('clean Microsoft 365 message passes', () => {
  const m = analyze(fixture('m365-clean.eml'));
  assert.equal(m.verdict.level, 'ok');
  assert.ok(titles(m).includes('Microsoft: not spam'));
  assert.ok(titles(m).includes('Composite authentication passed'));
  assert.equal(m.dmarc.action, 'none');
});

test('glossary explains known headers and falls back for custom ones', async () => {
  const { explain, decode } = await import('../src/glossary.js');
  assert.match(explain('Received').tip, /bottom up/);
  assert.match(explain('X-MS-Exchange-Organization-Network-Message-Id').summary, /Microsoft Exchange/);
  assert.match(explain('X-Acme-Trace').summary, /custom header/);
  const m = analyze(fixture('m365-phish.eml'));
  const report = m.headers[m.microsoft.reportIndex];
  const rows = decode(report);
  assert.deepEqual(rows.find((r) => r.label === 'CAT'), { label: 'CAT', value: 'PHSH', note: 'Phishing' });
  assert.equal(rows.find((r) => r.label === 'SCL').note, 'Spam');
  const auth = decode(m.headers[m.authIndex]);
  assert.equal(auth.find((r) => r.label === 'compauth').value, 'fail');
});
