import { describe, expect, it } from 'vitest';

import {
  classifyHost,
  HostRefusedError,
  readHost,
  requireUnambiguousHost,
  type Reading,
  type RefusalCode,
} from '../src/index.js';

function refusalCode(host: string, options?: Parameters<typeof classifyHost>[1]): RefusalCode {
  const verdict = classifyHost(host, options);
  if (verdict.ok) throw new Error(`expected ${JSON.stringify(host)} to be refused, got ${verdict.canonical}`);
  return verdict.code;
}

function readingFor(host: string, dialect: string): Reading {
  const reading = readHost({ raw: host, inner: host, bracketed: false }).find((entry) => entry.dialect === dialect);
  if (reading === undefined) throw new Error(`no reading for ${dialect}`);
  return reading;
}

describe('hosts every grammar agrees about', () => {
  it('accepts a plain dotted quad that is not reserved', () => {
    const verdict = classifyHost('93.184.216.34');
    expect(verdict.ok).toBe(true);
    if (!verdict.ok) return;
    expect(verdict.kind).toBe('address');
    expect(verdict.canonical).toBe('93.184.216.34');
  });

  it('reports the same address from all five grammars for a dotted quad', () => {
    const readings = readHost({ raw: '8.8.8.8', inner: '8.8.8.8', bracketed: false });
    expect(readings.filter((reading) => reading.kind === 'address')).toHaveLength(5);
  });

  it('accepts an ordinary registered name', () => {
    const verdict = classifyHost('example.org');
    expect(verdict.ok).toBe(true);
    if (!verdict.ok || verdict.kind !== 'registered-name') return;
    expect(verdict.name).toBe('example.org');
  });

  it('lowercases a name rather than treating case as a disagreement', () => {
    const verdict = classifyHost('EXAMPLE.ORG');
    expect(verdict.ok).toBe(true);
    if (!verdict.ok || verdict.kind !== 'registered-name') return;
    expect(verdict.name).toBe('example.org');
  });

  it('accepts a fully qualified name with a trailing dot', () => {
    expect(classifyHost('example.org.').ok).toBe(true);
  });

  it('accepts an underscore label, which DNS uses and the URI grammar allows', () => {
    expect(classifyHost('_dmarc.example.org').ok).toBe(true);
  });

  it('accepts a bracketed public IPv6 literal and keeps the brackets in the canonical form', () => {
    const verdict = classifyHost('[2606:2800:220:1:248:1893:25c8:1946]');
    expect(verdict.ok).toBe(true);
    if (!verdict.ok) return;
    expect(verdict.canonical).toBe('[2606:2800:220:1:248:1893:25c8:1946]');
  });
});

describe('a leading zero is read as octal by one grammar and decimal by another', () => {
  it('refuses 010.0.0.1 even though the URL Standard reading is a public address', () => {
    expect(refusalCode('010.0.0.1')).toBe('reserved-range');
  });

  it('shows the two readings that make 010.0.0.1 dangerous', () => {
    const whatwg = readingFor('010.0.0.1', 'whatwg');
    const lenient = readingFor('010.0.0.1', 'decimal-lenient');
    expect(whatwg.kind).toBe('address');
    expect(lenient.kind).toBe('address');
    if (whatwg.kind !== 'address' || lenient.kind !== 'address') return;
    expect(whatwg.address).toEqual({ family: 4, bits: (8 * 2 ** 24 + 1) >>> 0 });
    expect(lenient.address).toEqual({ family: 4, bits: (10 * 2 ** 24 + 1) >>> 0 });
  });

  it('names the private range in the message even though the string says 010', () => {
    const verdict = classifyHost('010.0.0.1');
    expect(verdict.ok).toBe(false);
    if (verdict.ok) return;
    expect(verdict.message).toContain('10.0.0.0/8');
    expect(verdict.message).toContain('RFC 1918');
  });

  it('refuses 0177.0.0.1, where one grammar reaches loopback and another reaches a public host', () => {
    expect(refusalCode('0177.0.0.1')).toBe('reserved-range');
    const lenient = readingFor('0177.0.0.1', 'decimal-lenient');
    if (lenient.kind !== 'address') throw new Error('expected an address');
    expect(lenient.address).toEqual({ family: 4, bits: (177 * 2 ** 24 + 1) >>> 0 });
  });

  it('refuses 0100.0.0.1 for the disagreement alone, with no reserved range involved', () => {
    expect(refusalCode('0100.0.0.1')).toBe('value-disagreement');
  });

  it('records that inet_pton refuses a leading zero outright while the URL Standard reads it as octal', () => {
    const pton = readingFor('010.0.0.1', 'posix-pton');
    expect(pton.kind).toBe('malformed-literal');
    expect(pton.detail).toContain('leading zero');
  });

  it('still refuses the ambiguity after the reserved range has been waived by policy', () => {
    expect(refusalCode('010.0.0.1', { allowReservedScopes: ['private'] })).toBe('value-disagreement');
  });
});

describe('spellings of loopback that a check on the raw string never sees', () => {
  const spellings = [
    '0x7f.0.0.1',
    '0x7f000001',
    '2130706433',
    '127.1',
    '0177.0.0.1',
    '017700000001',
    '127.0.0.1.',
    '[::ffff:127.0.0.1]',
    '[::ffff:7f00:1]',
    '[2002:7f00:1::]',
    '[64:ff9b::127.0.0.1]',
  ];

  it('a prefix check on the raw string sees nothing wrong with nine of the eleven', () => {
    const naiveGuard = (host: string): boolean => host.startsWith('127.') || host === 'localhost';
    const invisible = spellings.filter((spelling) => !naiveGuard(spelling));
    expect(invisible).toHaveLength(9);
    expect(spellings.filter(naiveGuard)).toEqual(['127.1', '127.0.0.1.']);
  });

  it('refuses every one of them', () => {
    for (const spelling of spellings) {
      expect([spelling, refusalCode(spelling)]).toEqual([spelling, 'reserved-range']);
    }
  });

  it('refuses the bare integer form and says which grammars read loopback out of it', () => {
    const verdict = classifyHost('2130706433');
    expect(verdict.ok).toBe(false);
    if (verdict.ok) return;
    expect(verdict.message).toContain('127.0.0.1');
    expect(verdict.message).toContain('posix-aton');
  });

  it('refuses a bare IPv6 loopback literal that only the socket layer accepts', () => {
    expect(refusalCode('::1')).toBe('reserved-range');
  });

  it('refuses the bracketed IPv6 loopback literal', () => {
    expect(refusalCode('[::1]')).toBe('reserved-range');
  });
});

describe('an IPv4 mapped literal loses the octets once it is serialized', () => {
  it('canonicalises [::ffff:127.0.0.1] to text that no longer contains 127', () => {
    const verdict = classifyHost('[::ffff:127.0.0.1]', { allowReservedScopes: ['loopback'] });
    expect(verdict.ok).toBe(true);
    if (!verdict.ok) return;
    expect(verdict.canonical).toBe('[::ffff:7f00:1]');
    expect(verdict.canonical).not.toContain('127');
  });

  it('follows the mapped suffix down to the IPv4 address the packet actually reaches', () => {
    const verdict = classifyHost('[::ffff:127.0.0.1]');
    expect(verdict.ok).toBe(false);
    if (verdict.ok) return;
    expect(verdict.message).toContain('127.0.0.0/8');
    expect(verdict.message).toContain('IPv4 mapped suffix');
  });

  it('refuses the cloud metadata address wrapped in an IPv4 mapped literal', () => {
    const verdict = classifyHost('[::ffff:169.254.169.254]');
    expect(verdict.ok).toBe(false);
    if (verdict.ok) return;
    expect(verdict.message).toContain('169.254.0.0/16');
  });

  it('refuses an IPv4 mapped literal even when the embedded address is public', () => {
    const verdict = classifyHost('[::ffff:8.8.8.8]');
    expect(verdict.ok).toBe(false);
    if (verdict.ok) return;
    expect(verdict.message).toContain('::ffff:0:0/96');
  });

  it('follows the NAT64 well known prefix to the embedded address', () => {
    const verdict = classifyHost('[64:ff9b::10.0.0.1]');
    expect(verdict.ok).toBe(false);
    if (verdict.ok) return;
    expect(verdict.message).toContain('10.0.0.0/8');
  });

  it('follows the 6to4 prefix to the embedded address', () => {
    const verdict = classifyHost('[2002:c0a8:101::1]');
    expect(verdict.ok).toBe(false);
    if (verdict.ok) return;
    expect(verdict.message).toContain('192.168.0.0/16');
  });

  it('refuses the unspecified address', () => {
    expect(refusalCode('[::]')).toBe('reserved-range');
  });
});

describe('IDNA mapping happens in the URL Standard and nowhere below it', () => {
  it('refuses circled digits, which map to ASCII digits and turn a name into a loopback literal', () => {
    expect(refusalCode('①②⑦.0.0.1')).toBe('reserved-range');
  });

  it('records the mapping in the whatwg reading so the change is visible', () => {
    const reading = readingFor('①②⑧.0.0.1', 'whatwg');
    expect(reading.detail).toContain('IDNA mapping');
    expect(reading.detail).toContain('U+2460');
  });

  it('leaves the other grammars reading the unmapped string as a name', () => {
    const reading = readingFor('①②⑧.0.0.1', 'posix-aton');
    expect(reading.kind).toBe('registered-name');
  });

  it('refuses fullwidth digits with an ideographic full stop', () => {
    expect(refusalCode('１２７。0．0。1')).toBe('reserved-range');
  });

  it('refuses a soft hyphen hidden inside a loopback literal, because mapping deletes it', () => {
    expect(refusalCode('1\u00ad27.0.0.1')).toBe('reserved-range');
  });

  it('refuses the sharp s, which transitional and nontransitional processing map differently', () => {
    expect(refusalCode('straße.example')).toBe('deviation-code-point');
  });

  it('refuses a zero width joiner for the same reason', () => {
    expect(refusalCode('a\u200db.example.org')).toBe('deviation-code-point');
  });

  it('refuses a code point outside the mapping table rather than guessing at it', () => {
    const verdict = classifyHost('münchen.de');
    expect(verdict.ok).toBe(false);
    if (verdict.ok) return;
    expect(verdict.code).toBe('unmapped-code-point');
    expect(verdict.message).toContain('Punycode');
  });

  it('accepts the already converted ASCII form of the same name', () => {
    expect(classifyHost('xn--mnchen-3ya.de').ok).toBe(true);
  });
});

describe('percent decoding happens in the URL Standard and nowhere below it', () => {
  it('refuses a percent encoded loopback literal', () => {
    expect(refusalCode('%31%32%37.0.0.1')).toBe('reserved-range');
  });

  it('refuses a percent encoded name because the two stacks look up two different names', () => {
    expect(refusalCode('%65xample.org')).toBe('name-disagreement');
  });

  it('reports which name each grammar would actually look up', () => {
    const verdict = classifyHost('%65xample.org');
    expect(verdict.ok).toBe(false);
    if (verdict.ok) return;
    expect(verdict.message).toContain('"example.org"');
    expect(verdict.message).toContain('"%65xample.org"');
  });
});

describe('one grammar sends it to DNS while another refuses or dials it', () => {
  it('refuses a hexadecimal literal that RFC 3986 reads as an ordinary name', () => {
    const verdict = classifyHost('0xc0.0xa8.0x01.0x01');
    expect(verdict.ok).toBe(false);
    if (verdict.ok) return;
    expect(verdict.code).toBe('reserved-range');
    expect(verdict.message).toContain('192.168.0.0/16');
  });

  it('refuses a name whose last label parses as a number to the URL Standard alone', () => {
    expect(refusalCode('①②⑨.0.0.4')).toBe('classification-disagreement');
  });

  it('refuses an octet larger than 255, which is a hard error to four grammars and a name to one', () => {
    expect(refusalCode('999.999.999.999')).toBe('refusal-disagreement');
  });

  it('refuses a five part dotted literal for the same reason', () => {
    expect(refusalCode('1.2.3.4.5')).toBe('refusal-disagreement');
  });

  it('refuses a value that does not fit in 32 bits', () => {
    expect(refusalCode('4294967296')).toBe('refusal-disagreement');
  });

  it('refuses a trailing dot on an address literal, which only the URL Standard strips', () => {
    expect(refusalCode('93.184.216.34.')).toBe('classification-disagreement');
  });

  it('refuses a bare 0x with no digits, which the URL Standard reads as zero and inet_aton refuses', () => {
    const whatwg = readingFor('0x.0x.0x.0x', 'whatwg');
    const aton = readingFor('0x.0x.0x.0x', 'posix-aton');
    expect(whatwg.kind).toBe('address');
    expect(aton.kind).toBe('registered-name');
    expect(refusalCode('0x.0x.0x.0x')).toBe('reserved-range');
  });
});

describe('reserved IPv4 and IPv6 ranges', () => {
  const reserved = [
    '0.0.0.0',
    '10.1.2.3',
    '100.64.0.1',
    '127.0.0.1',
    '169.254.169.254',
    '172.16.0.1',
    '192.0.2.1',
    '192.168.1.1',
    '198.18.0.1',
    '203.0.113.9',
    '224.0.0.1',
    '240.0.0.1',
    '255.255.255.255',
    '[fe80::1]',
    '[fc00::1]',
    '[2001:db8::1]',
    '[ff02::1]',
  ];

  it('refuses every reserved address in the table', () => {
    for (const host of reserved) {
      expect([host, refusalCode(host)]).toEqual([host, 'reserved-range']);
    }
  });

  it('picks the most specific range when two of them overlap', () => {
    const verdict = classifyHost('[::1]');
    expect(verdict.ok).toBe(false);
    if (verdict.ok) return;
    expect(verdict.message).toContain('::1/128');
    expect(verdict.message).not.toContain('::/96');
  });

  it('accepts a reserved address when the caller names the scope', () => {
    const verdict = classifyHost('192.168.1.1', { allowReservedScopes: ['private'] });
    expect(verdict.ok).toBe(true);
    if (!verdict.ok || verdict.kind !== 'address') return;
    expect(verdict.reserved?.range.cidr).toBe('192.168.0.0/16');
  });

  it('does not let one waived scope waive a different one', () => {
    expect(refusalCode('127.0.0.1', { allowReservedScopes: ['private'] })).toBe('reserved-range');
  });
});

describe('names that never reach public DNS', () => {
  it('refuses localhost', () => {
    expect(refusalCode('localhost')).toBe('reserved-name');
  });

  it('refuses a subdomain of localhost', () => {
    expect(refusalCode('anything.localhost')).toBe('reserved-name');
  });

  it('refuses an mDNS name', () => {
    expect(refusalCode('printer.local')).toBe('reserved-name');
  });

  it('refuses a home network name', () => {
    expect(refusalCode('router.home.arpa')).toBe('reserved-name');
  });

  it('refuses a reverse lookup name', () => {
    expect(refusalCode('1.0.0.127.in-addr.arpa')).toBe('reserved-name');
  });

  it('refuses a single label that the resolver completes from the search list', () => {
    expect(refusalCode('intranet')).toBe('ambiguous-name');
  });

  it('accepts a single label when the caller opts into the search list', () => {
    expect(classifyHost('intranet', { allowSingleLabelNames: true }).ok).toBe(true);
  });

  it('does not let allowSingleLabelNames smuggle localhost through', () => {
    expect(refusalCode('localhost', { allowSingleLabelNames: true })).toBe('reserved-name');
  });

  it('refuses a reg-name character that DNS has no answer for', () => {
    expect(refusalCode('a!b.example.org')).toBe('unusable-name');
  });

  it('refuses a label longer than 63 characters', () => {
    expect(refusalCode(`${'a'.repeat(64)}.example.org`)).toBe('unusable-name');
  });

  it('refuses a name with an empty label', () => {
    expect(refusalCode('a..example.org')).toBe('unusable-name');
  });
});

describe('framing and input hygiene', () => {
  it('refuses the empty host', () => {
    expect(refusalCode('')).toBe('no-valid-reading');
  });

  it('refuses an unclosed bracket', () => {
    expect(refusalCode('[::1')).toBe('malformed-framing');
  });

  it('refuses a closing bracket with no opening one', () => {
    expect(refusalCode('::1]')).toBe('malformed-framing');
  });

  it('refuses nested brackets', () => {
    expect(refusalCode('[[::1]]')).toBe('malformed-framing');
  });

  it('refuses a host with a space rather than trimming it', () => {
    expect(refusalCode(' 93.184.216.34')).toBe('forbidden-code-point');
  });

  it('refuses a host carrying a newline, and names the code point and the index', () => {
    const verdict = classifyHost('example.org\r\nHost: elsewhere');
    expect(verdict.ok).toBe(false);
    if (verdict.ok) return;
    expect(verdict.code).toBe('forbidden-code-point');
    expect(verdict.message).toContain('U+000D');
    expect(verdict.message).toContain('index 11');
  });

  it('refuses a tab', () => {
    expect(refusalCode('exa\tmple.org')).toBe('forbidden-code-point');
  });

  it('refuses a null byte', () => {
    expect(refusalCode('example.org\u0000')).toBe('forbidden-code-point');
  });

  it('throws when the host is not a string, rather than coercing it', () => {
    // A caller that hands over a URL object has already lost the original spelling.
    expect(() => classifyHost({ hostname: '127.0.0.1' } as unknown as string)).toThrow(TypeError);
  });

  it('refuses an IPvFuture literal, which names an address family nobody has defined', () => {
    expect(refusalCode('[v7.fe80::1]')).toBe('no-valid-reading');
  });

  it('refuses an IPv6 literal with a zone identifier', () => {
    expect(refusalCode('[fe80::1%25eth0]')).toBe('no-valid-reading');
  });
});

describe('every refusal explains itself', () => {
  const samples = [
    '',
    ' 93.184.216.34',
    '[::1',
    'straße.example',
    'münchen.de',
    '127.0.0.1',
    '0100.0.0.1',
    '①②⑨.0.0.4',
    '999.999.999.999',
    '%65xample.org',
    'a!b.example.org',
    'intranet',
    'localhost',
    '[v7.fe80::1]',
  ];

  it('produces a full sentence with a closing instruction for every refusal code', () => {
    const seen = new Set<RefusalCode>();
    for (const host of samples) {
      const verdict = classifyHost(host);
      expect(verdict.ok).toBe(false);
      if (verdict.ok) continue;
      seen.add(verdict.code);
      expect(verdict.message.length).toBeGreaterThan(120);
      expect(verdict.message.trimEnd().endsWith('.')).toBe(true);
    }
    expect(seen.size).toBe(13);
  });

  it('uses no dashes as punctuation anywhere in a refusal message', () => {
    for (const host of samples) {
      const verdict = classifyHost(host);
      if (verdict.ok) continue;
      expect(verdict.message).not.toMatch(/[–—]/);
    }
  });
});

describe('requireUnambiguousHost', () => {
  it('returns the accepted host', () => {
    const accepted = requireUnambiguousHost('93.184.216.34');
    expect(accepted.kind).toBe('address');
  });

  it('throws HostRefusedError carrying the code, the host and every reading', () => {
    try {
      requireUnambiguousHost('0177.0.0.1');
      throw new Error('expected a refusal');
    } catch (error) {
      expect(error).toBeInstanceOf(HostRefusedError);
      if (!(error instanceof HostRefusedError)) return;
      expect(error.code).toBe('reserved-range');
      expect(error.host).toBe('0177.0.0.1');
      expect(error.readings).toHaveLength(5);
    }
  });
});
