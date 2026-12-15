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
