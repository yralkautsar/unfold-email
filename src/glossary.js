// Plain-English notes for common headers, plus decoders that turn a few headers into labelled rows.
// Pure functions: no DOM, so Node tests can cover them.
import { fields, CATEGORY, VERDICT, SAFETY_TIP, DIRECTION, sclMeaning, bclMeaning, compauthReason } from './microsoft.js';

// name (lower case): [what it is, how to read it]
const NOTES = {
  'received': ['A stamp each mail server adds when it accepts the message: who handed it over, who took it, and when.', 'Read them from the bottom up. The lowest one is closest to the sender. Only the top few, added by your own provider, are certain to be genuine.'],
  'return-path': ['The bounce address, also called the envelope sender or MAIL FROM. Failed-delivery notices go here.', 'SPF checks this domain. It often differs from From when a newsletter or CRM tool sends on someone\'s behalf.'],
  'delivered-to': ['The mailbox the receiving server delivered this copy to.', 'If it is not in To or Cc, you got the message by Bcc, forward, or a mailing list.'],
  'x-original-to': ['The address the message was first sent to before any forwarding or alias.', ''],
  'authentication-results': ['Your mail provider\'s verdict on SPF, DKIM and DMARC for this message.', 'Trust the topmost one: your own provider wrote it. Lower ones were added by servers along the way.'],
  'arc-authentication-results': ['A copy of the authentication results, sealed by a server that forwarded the message (ARC).', 'Useful when forwarding broke SPF or DKIM. The i= number counts the forwarding hops.'],
  'arc-seal': ['A signature over the ARC headers, so the next server can tell they were not edited.', ''],
  'arc-message-signature': ['A DKIM-style signature added by a forwarding server as part of ARC.', ''],
  'received-spf': ['The SPF check written by the receiving server: is the sending IP allowed to send for this domain?', 'pass is good. softfail and fail mean the IP is not on the domain\'s list.'],
  'dkim-signature': ['A cryptographic signature from the sending domain over the body and selected headers.', 'd= is the signing domain and s= the key selector. The result appears in Authentication-Results.'],
  'from': ['The sender shown in your mail app. The sender can type anything here.', 'DMARC is what ties this address to a real, checked domain.'],
  'sender': ['The mailbox that actually sent the message, when it differs from From.', 'Shown by some apps as "on behalf of".'],
  'reply-to': ['Where your reply goes when you press Reply.', 'A Reply-To on another domain is a common phishing trick to collect answers.'],
  'to': ['The visible recipients.', ''],
  'cc': ['Visible copy recipients.', ''],
  'subject': ['The subject line. Non-English text is encoded as =?charset?...?= and decoded for display.', ''],
  'date': ['When the sender\'s mail app says it wrote the message. The sender sets it, so it can be wrong.', 'Compare it with the first Received time to spot a bad clock or a faked date.'],
  'message-id': ['A unique ID the sending system gives the message.', 'The domain after @ often names the real sending system.'],
  'in-reply-to': ['The Message-ID of the message this one replies to.', ''],
  'references': ['The Message-IDs of earlier messages in the thread.', ''],
  'mime-version': ['Says the message uses MIME formatting. Almost always 1.0.', ''],
  'content-type': ['The kind of content: plain text, HTML, or several parts (multipart) such as text plus attachments.', 'boundary= is the marker line that separates the parts.'],
  'content-transfer-encoding': ['How the content is encoded for transport, such as base64 or quoted-printable.', ''],
  'content-language': ['The language the sender\'s app set for the message.', ''],
  'list-id': ['Identifies the mailing list that sent the message.', ''],
  'list-unsubscribe': ['The link or address to unsubscribe from a list or newsletter.', 'Legitimate bulk senders include it. Its absence on marketing mail is a bad sign.'],
  'list-unsubscribe-post': ['Enables one-click unsubscribe from the mail app.', ''],
  'precedence': ['Marks bulk or list mail so auto-replies skip it.', ''],
  'x-mailer': ['The app that created the message.', ''],
  'user-agent': ['The app that created the message.', ''],
  'x-spam-flag': ['Set to YES when a spam filter, often SpamAssassin, judged the message as spam.', ''],
  'x-spam-status': ['The spam filter\'s verdict and score.', ''],
  'x-beenthere': ['Added by a mailing list or Google Group that passed the message on.', ''],
  'x-received': ['Google\'s internal delivery stamp. It does not change the route.', ''],
  'x-google-smtp-source': ['An internal Google tracking value.', ''],
  'x-gm-message-state': ['An internal Gmail value.', ''],
  'x-forwarded-to': ['The address a forwarding rule sent this copy to.', ''],
  'x-forwarded-for': ['The addresses involved in forwarding.', ''],
  'x-originating-ip': ['The IP of the device or network the sender used, added by some webmail services.', ''],
  'thread-index': ['Outlook\'s value for grouping messages into conversations.', ''],
  'thread-topic': ['Outlook\'s conversation topic, usually the original subject.', ''],
  'x-ms-has-attach': ['Outlook\'s flag for whether the message has attachments.', ''],
  'x-forefront-antispam-report': ['Microsoft 365\'s spam and threat filtering report.', 'CAT is the threat category and SFV the filtering verdict. Microsoft says SCL does not decide the action in cloud mailboxes.'],
  'x-microsoft-antispam': ['Extra Microsoft 365 filtering data, mainly the bulk complaint level (BCL).', 'BCL runs 0 to 9. Microsoft\'s default bulk threshold is 7.'],
  'x-microsoft-antispam-mailbox-delivery': ['Microsoft\'s notes on how the message was delivered to the mailbox.', ''],
  'x-ms-exchange-organization-scl': ['The spam confidence level Exchange stored for this message.', '-1 means filtering was skipped, 0 and 1 not spam, 5 and 6 spam, 7 to 9 high confidence spam.'],
  'x-ms-exchange-organization-authas': ['How Exchange classed the sender: Anonymous for outside mail, Internal for your own organization.', ''],
  'x-ms-exchange-organization-authsource': ['The Microsoft server that classified the sender.', ''],
};

const PREFIXES = [
  ['arc-', ['Part of ARC, which lets forwarding servers vouch for the original authentication results.', '']],
  ['x-ms-exchange-', ['An internal Microsoft Exchange value.', '']],
  ['x-microsoft-', ['An internal Microsoft 365 value.', '']],
  ['x-google-', ['An internal Google value.', '']],
  ['x-gm-', ['An internal Gmail value.', '']],
  ['list-', ['Mailing list information.', '']],
  ['x-', ['A custom header added by a mail server or app. It has no standard meaning.', '']],
];

export function explain(name) {
  const key = String(name || '').toLowerCase();
  const hit = NOTES[key] || PREFIXES.find(([p]) => key.startsWith(p))?.[1] || ['A message header.', ''];
  return { summary: hit[0], tip: hit[1] };
}

const ROW = (label, value, note = '') => (value === '' || value == null ? null : { label, value: String(value), note });

// Labelled rows for headers worth decoding. `ctx` passes model data the header alone lacks.
export function decode(header, ctx = {}) {
  const name = header.name.toLowerCase();
  const v = header.value;
  const rows = [];
  const push = (...r) => r.forEach((x) => x && rows.push(x));

  if (name === 'received' && ctx.hop) {
    const h = ctx.hop;
    push(ROW('From', h.from), ROW('Sender IP', h.ip), ROW('By', h.by), ROW('Protocol', h.with), ROW('For', h.for), ROW('Time', ctx.formatTime ? ctx.formatTime(h.time) : ''));
  } else if (name === 'authentication-results' || name === 'arc-authentication-results') {
    for (const [key, label] of [['spf', 'SPF'], ['dkim', 'DKIM'], ['dmarc', 'DMARC'], ['compauth', 'compauth']]) {
      const re = new RegExp(`\\b${key}=([a-z]+)([^;]*)`, 'gi');
      let m;
      while ((m = re.exec(v))) {
        const rest = m[2];
        const detail = key === 'compauth'
          ? compauthReason((/reason=(\d+)/i.exec(rest) || [])[1])
          : [(/smtp\.mailfrom=([^\s;]+)/i.exec(rest) || [])[1], (/header\.(?:d|i|from)=@?([^\s;]+)/i.exec(rest) || [])[1], (/action=([a-z.]+)/i.exec(rest) || [])[1] && `action ${(/action=([a-z.]+)/i.exec(rest))[1]}`].filter(Boolean).join(', ');
        push(ROW(label, m[1], detail));
      }
    }
  } else if (name === 'received-spf') {
    push(ROW('Result', v.split(/\s/)[0]), ROW('Client IP', (/client-ip=([^;\s]+)/i.exec(v) || [])[1] || ''), ROW('HELO', (/helo=([^;\s]+)/i.exec(v) || [])[1] || ''));
  } else if (name === 'dkim-signature') {
    const f = (k) => (new RegExp(`(?:^|;)\\s*${k}=([^;]+)`).exec(v) || [])[1]?.trim() || '';
    const signed = f('h');
    push(ROW('Domain (d)', f('d')), ROW('Selector (s)', f('s')), ROW('Algorithm (a)', f('a')),
      ROW('Signed headers (h)', signed.length > 90 ? `${signed.slice(0, 90)}…` : signed));
  } else if (name === 'x-forefront-antispam-report') {
    const f = fields(v);
    const cat = CATEGORY[(f.CAT || '').toUpperCase()];
    const sfv = VERDICT[(f.SFV || '').toUpperCase()];
    const tip = SAFETY_TIP[f.SFTY];
    push(
      ROW('CAT', f.CAT, cat ? cat[1] : ''),
      ROW('SFV', f.SFV, sfv ? sfv[1] : ''),
      ROW('SCL', f.SCL, sclMeaning(f.SCL)),
      ROW('SFTY', f.SFTY, tip ? tip[1] : ''),
      ROW('DIR', f.DIR, DIRECTION[(f.DIR || '').toUpperCase()] || ''),
      ROW('CIP', f.CIP, 'Connecting IP'),
      ROW('CTRY', f.CTRY, 'Country of the connecting IP'),
      ROW('IPV', f.IPV, { CAL: 'IP is on the allow list, filtering skipped', NLI: 'IP is not on any reputation list' }[(f.IPV || '').toUpperCase()] || ''),
      ROW('PTR', f.PTR, 'Reverse DNS of the connecting IP'),
      ROW('H', f.H, 'Name the server gave in HELO'),
      ROW('LANG', f.LANG, 'Detected language'),
      ROW('SRV', f.SRV, (f.SRV || '').toUpperCase() === 'BULK' ? 'Identified as bulk mail' : ''),
    );
  } else if (name === 'x-microsoft-antispam') {
    const f = fields(v);
    push(ROW('BCL', f.BCL, bclMeaning(f.BCL)));
  } else if (name === 'x-ms-exchange-organization-scl') {
    push(ROW('SCL', v.trim(), sclMeaning(v.trim())));
  } else if (name === 'content-type') {
    const p = (k) => (new RegExp(`${k}="?([^";]+)"?`, 'i').exec(v) || [])[1] || '';
    push(ROW('Type', v.split(';')[0].trim()), ROW('Charset', p('charset')), ROW('Boundary', p('boundary')));
  } else if (name === 'date' && ctx.formatTime) {
    push(ROW('In your time zone', ctx.formatTime(ctx.date)));
  }
  return rows;
}
