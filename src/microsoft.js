// Microsoft 365 (Exchange Online Protection) filtering headers.
// Field meanings follow Microsoft's "Anti-spam message headers in Microsoft 365" page:
// https://learn.microsoft.com/defender-office-365/message-headers-eop-mdo
// Microsoft says SCL does not decide the action in cloud organizations; CAT and SFV do.
// So findings come from CAT, SFV, SFTY, BCL and compauth, and SCL is shown for reference only.

// level, label
export const CATEGORY = {
  AMP: ['bad', 'Anti-malware policy'],
  BIMP: ['bad', 'Brand impersonation'],
  BULK: ['info', 'Bulk mail'],
  DIMP: ['bad', 'Domain impersonation'],
  FTBP: ['bad', 'Blocked attachment type'],
  GIMP: ['bad', 'Mailbox intelligence impersonation'],
  HPHSH: ['bad', 'High confidence phishing'],
  HPHISH: ['bad', 'High confidence phishing'],
  HSPM: ['warn', 'High confidence spam'],
  INTOS: ['bad', 'Phishing from inside the organization'],
  MALW: ['bad', 'Malware'],
  OSPM: ['warn', 'Outbound spam'],
  PHSH: ['bad', 'Phishing'],
  SAP: ['bad', 'Safe Attachments detection'],
  SPM: ['warn', 'Spam'],
  SPOOF: ['bad', 'Spoofing'],
  UIMP: ['bad', 'User impersonation'],
  NONE: ['ok', 'No threat category'],
};

export const VERDICT = {
  BLK: ['warn', 'Sender is on the recipient\'s Blocked Senders list'],
  NSPM: ['ok', 'Not spam'],
  SFE: ['info', 'Sender is on the recipient\'s Safe Senders list, so spam filtering was skipped'],
  SKA: ['info', 'An anti-spam policy allow list let it through, so spam filtering was skipped'],
  SKB: ['warn', 'Sender matched an anti-spam policy block list'],
  SKI: ['info', 'The sending IP is on the IP Allow List, so spam filtering was skipped'],
  SKN: ['info', 'A mail flow rule bypassed spam filtering'],
  SKQ: ['info', 'Released from quarantine by an admin or the recipient'],
  SKS: ['warn', 'A rule marked it as spam before filtering'],
  SPM: ['warn', 'Spam filtering marked it as spam'],
};
const SKIPPED = new Set(['SFE', 'SKA', 'SKI', 'SKN']);

export const SAFETY_TIP = {
  '9.19': ['warn', 'Domain impersonation'],
  '9.20': ['warn', 'User impersonation'],
  '9.25': ['info', 'First contact safety tip: the recipient rarely or never gets mail from this sender'],
};

export const DIRECTION = { INB: 'Inbound', OUT: 'Outbound', INT: 'Internal' };

export function compauthReason(code) {
  const c = String(code || '');
  const exact = {
    '000': 'DMARC failed and the domain asks for quarantine or reject',
    '001': 'No working authentication: no records, or weak ones such as SPF ~all or DMARC p=none',
    '002': 'An admin policy blocks spoofed mail for this sender',
    '010': 'DMARC failed for one of the organization\'s own domains',
    '100': 'SPF or aligned DKIM passed',
    '101': 'DKIM signed by the From domain',
    '102': 'SPF passed and the MAIL FROM domain matches From',
    '109': 'No DMARC record, but it would have passed',
    '115': 'Sent from a Microsoft 365 organization that owns the From domain',
    '130': 'A trusted ARC sealer overrode a DMARC failure',
    '601': 'The From domain belongs to the organization, but the message came from outside',
    '905': 'DMARC not enforced because of complex routing, such as an on-premises server in the path',
  };
  if (exact[c]) return exact[c];
  const range = { 0: 'Failed', 1: 'Passed', 2: 'Soft pass', 3: 'Not checked', 4: 'Skipped', 5: 'DMARC not enforced for a delivery report', 6: 'Failed implicit authentication', 7: 'Passed implicit authentication', 9: 'Skipped' }[c[0]];
  return range || '';
}

// Splits "CIP:1.2.3.4;CTRY:NL;SCL:5;" into { CIP: '1.2.3.4', CTRY: 'NL', SCL: '5' }.
export function fields(value) {
  const out = {};
  for (const part of String(value || '').split(';')) {
    const at = part.indexOf(':');
    if (at < 1) continue;
    const key = part.slice(0, at).trim().toUpperCase();
    if (key && !(key in out)) out[key] = part.slice(at + 1).trim();
  }
  return out;
}

export function parseMicrosoft(headers, indexOf) {
  const reportIndex = indexOf('X-Forefront-Antispam-Report');
  const antispamIndex = indexOf('X-Microsoft-Antispam');
  const sclIndex = indexOf('X-MS-Exchange-Organization-SCL');
  const authAsIndex = indexOf('X-MS-Exchange-Organization-AuthAs');
  if (reportIndex < 0 && antispamIndex < 0 && sclIndex < 0) return null;
  const report = reportIndex >= 0 ? fields(headers[reportIndex].value) : {};
  const antispam = antispamIndex >= 0 ? fields(headers[antispamIndex].value) : {};
  const scl = report.SCL ?? (sclIndex >= 0 ? headers[sclIndex].value.trim() : '');
  return {
    reportIndex, antispamIndex, sclIndex, authAsIndex,
    cat: (report.CAT || '').toUpperCase(),
    sfv: (report.SFV || '').toUpperCase(),
    scl,
    sclIndexForRef: report.SCL != null ? reportIndex : sclIndex,
    bcl: antispam.BCL ?? '',
    sfty: report.SFTY || '',
    dir: (report.DIR || '').toUpperCase(),
    ipv: (report.IPV || '').toUpperCase(),
    cip: report.CIP || '',
    ctry: report.CTRY || '',
    helo: report.H || '',
    ptr: report.PTR || '',
    lang: report.LANG || '',
    srv: (report.SRV || '').toUpperCase(),
    authAs: authAsIndex >= 0 ? headers[authAsIndex].value.trim() : '',
  };
}

export function sclMeaning(scl) {
  const n = Number(scl);
  if (scl === '' || isNaN(n)) return '';
  if (n === -1) return 'Spam filtering was skipped';
  if (n <= 1) return 'Not spam';
  if (n <= 4) return 'Not used by Microsoft 365';
  if (n <= 6) return 'Spam';
  return 'High confidence spam';
}

export function bclMeaning(bcl) {
  const n = Number(bcl);
  if (bcl === '' || isNaN(n)) return '';
  if (n === 0) return 'Not from a bulk sender';
  if (n <= 3) return 'Bulk sender with few complaints';
  if (n <= 7) return 'Bulk sender with a mixed number of complaints';
  return 'Bulk sender with many complaints';
}

// Adds Microsoft findings. `add(level, title, detail, refs)` and `at(header, text)` come from runChecks.
export function microsoftChecks(m, add, at) {
  const ms = m.microsoft;
  if (!ms) return;
  const rep = (key, value) => at(ms.reportIndex, `${key}:${value}`);

  const cat = CATEGORY[ms.cat];
  if (cat && ms.cat !== 'NONE') add(cat[0], `Microsoft flagged: ${cat[1]}`, `Microsoft 365 put this message in the ${ms.cat} threat category.`, [rep('CAT', ms.cat)]);

  const sfv = VERDICT[ms.sfv];
  if (sfv) {
    if (SKIPPED.has(ms.sfv)) add('info', 'Microsoft skipped spam filtering', `${sfv[1]}. Allow lists also let phishing through, so judge this message on its other findings.`, [rep('SFV', ms.sfv)]);
    else if (ms.sfv === 'NSPM' && (!cat || ms.cat === 'NONE')) add('ok', 'Microsoft: not spam', `Spam filtering passed it${ms.scl !== '' ? ` with spam confidence level ${ms.scl}` : ''}.`, [rep('SFV', ms.sfv)]);
    // A threat category already explains a spam verdict, so only report SFV on its own.
    else if (sfv[0] !== 'ok' && (!cat || cat[0] === 'ok' || cat[0] === 'info')) add(sfv[0], `Microsoft spam verdict (SFV:${ms.sfv})`, `${sfv[1]}.`, [rep('SFV', ms.sfv)]);
  }

  const tip = SAFETY_TIP[ms.sfty];
  if (tip) add(tip[0], `Microsoft safety tip ${ms.sfty}`, `${tip[1]}.`, [rep('SFTY', ms.sfty)]);

  if (ms.bcl !== '' && Number(ms.bcl) >= 7) add('warn', `Bulk complaint level ${ms.bcl}`, `${bclMeaning(ms.bcl)}. This meets Microsoft's default bulk threshold of 7.`, [at(ms.antispamIndex, `BCL:${ms.bcl}`)]);

  if (m.dmarc.action && !/^(none|pass)$/.test(m.dmarc.action) && m.dmarc.result !== 'pass') {
    add('info', `DMARC action: ${m.dmarc.action}`, 'Microsoft applied this action to the DMARC failure.', [at(m.authIndex, `action=${m.dmarc.action}`)]);
  }

  const ca = m.compauth;
  if (ca && ca.result) {
    const why = compauthReason(ca.reason);
    const detail = `Microsoft's composite check of SPF, DKIM, DMARC and its own signals. Reason ${ca.reason || 'not given'}${why ? `: ${why}` : ''}.`;
    const ref = [at(m.authIndex, `compauth=${ca.result}`)];
    if (ca.result === 'fail') add('bad', 'Composite authentication failed', detail, ref);
    else if (ca.result === 'softpass') add('info', 'Composite authentication soft pass', detail, ref);
    else if (ca.result === 'pass') add('ok', 'Composite authentication passed', detail, ref);
    else add('info', `Composite authentication: ${ca.result}`, detail, ref);
  }
}
