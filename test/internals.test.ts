import { describe, expect, it } from 'vitest';

import {
  applyIdnaMapping,
  describeReservedHit,
  DIALECTS,
  embeddedIpv4,
  findReservedRange,
  findSpecialUseName,
  formatIpv4,
  formatIpv6,
  parseIpv6,
  percentDecode,
  readHost,
  RESERVED_IPV4,
  RESERVED_IPV6,
} from '../src/index.js';

function groups(...values: number[]): [number, number, number, number, number, number, number, number] {
  const [a, b, c, d, e, f, g, h] = values;
  return [a ?? 0, b ?? 0, c ?? 0, d ?? 0, e ?? 0, f ?? 0, g ?? 0, h ?? 0];
}

function parse(literal: string) {
  const result = parseIpv6(literal);
  if (!result.ok) throw new Error(`expected ${literal} to parse: ${result.reason}`);
  return result.address;
}

describe('IPv6 parsing', () => {
  it('parses a full literal', () => {
    expect(parse('2001:db8:0:0:0:0:0:1').groups).toEqual(groups(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1));
  });

  it('parses a compressed literal', () => {
    expect(parse('2001:db8::1').groups).toEqual(groups(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1));
  });

  it('parses the loopback address', () => {
    expect(parse('::1').groups).toEqual(groups(0, 0, 0, 0, 0, 0, 0, 1));
  });

  it('parses a trailing dotted quad', () => {
    expect(parse('::ffff:127.0.0.1').groups).toEqual(groups(0, 0, 0, 0, 0, 0xffff, 0x7f00, 1));
  });

  it('rejects two compression markers, because the omitted group count would be undetermined', () => {
    const result = parseIpv6('2001::db8::1');
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.reason).toContain('at most once');
  });

  it('rejects a leading zero inside the trailing dotted quad, exactly as inet_pton does', () => {
    const result = parseIpv6('::ffff:127.0.0.01');
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.reason).toContain('leading zero');
  });

  it('rejects a zone identifier, which only has meaning on the machine that wrote it', () => {
    const result = parseIpv6('fe80::1%eth0');
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.reason).toContain('zone identifier');
  });

  it('rejects nine groups', () => {
    expect(parseIpv6('1:2:3:4:5:6:7:8:9').ok).toBe(false);
  });

  it('rejects seven groups with no compression marker', () => {
    expect(parseIpv6('1:2:3:4:5:6:7').ok).toBe(false);
  });

  it('rejects a single leading colon', () => {
    expect(parseIpv6(':1:2:3:4:5:6:7:8').ok).toBe(false);
  });

  it('rejects a trailing single colon', () => {
    expect(parseIpv6('1:2:3:4:5:6:7:').ok).toBe(false);
  });

  it('rejects an octet over 255 in the trailing dotted quad', () => {
    expect(parseIpv6('::ffff:127.0.0.256').ok).toBe(false);
  });
});

describe('IPv6 serialization', () => {
  it('compresses the longest run of zero groups', () => {
    expect(formatIpv6(groups(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1))).toBe('2001:db8::1');
  });

  it('does not compress a single zero group', () => {
    expect(formatIpv6(groups(1, 2, 3, 4, 5, 6, 0, 8))).toBe('1:2:3:4:5:6:0:8');
  });

  it('compresses a leading run', () => {
    expect(formatIpv6(groups(0, 0, 0, 0, 0, 0xffff, 0x7f00, 1))).toBe('::ffff:7f00:1');
  });

  it('serializes the all zero address', () => {
    expect(formatIpv6(groups())).toBe('::');
  });

  it('keeps the leftmost of two equally long runs', () => {
    expect(formatIpv6(groups(1, 0, 0, 4, 0, 0, 7, 8))).toBe('1::4:0:0:7:8');
  });

  it('round trips a dotted quad through the numeric form', () => {
    expect(formatIpv4(0x7f000001)).toBe('127.0.0.1');
  });
});

describe('embedded IPv4 addresses', () => {
  it('finds the IPv4 mapped suffix', () => {
    expect(embeddedIpv4({ family: 6, groups: groups(0, 0, 0, 0, 0, 0xffff, 0x7f00, 1) })).toEqual({
      bits: 0x7f000001,
      form: 'ipv4-mapped',
      label: 'the IPv4 mapped suffix',
    });
  });

  it('finds the deprecated IPv4 compatible suffix', () => {
    const found = embeddedIpv4({ family: 6, groups: groups(0, 0, 0, 0, 0, 0, 0x7f00, 1) });
    expect(found?.form).toBe('ipv4-compatible');
    expect(found?.bits).toBe(0x7f000001);
  });

  it('does not read the loopback address as an embedded IPv4 address', () => {
    expect(embeddedIpv4({ family: 6, groups: groups(0, 0, 0, 0, 0, 0, 0, 1) })).toBeUndefined();
  });

  it('finds the NAT64 well known prefix', () => {
    const found = embeddedIpv4({ family: 6, groups: groups(0x0064, 0xff9b, 0, 0, 0, 0, 0x0a00, 1) });
    expect(found?.form).toBe('nat64-well-known');
    expect(found?.bits).toBe(0x0a000001);
  });

  it('finds the 6to4 prefix, where the IPv4 address sits in the middle of the literal', () => {
    const found = embeddedIpv4({ family: 6, groups: groups(0x2002, 0x7f00, 0x0001, 0, 0, 0, 0, 0) });
    expect(found?.form).toBe('six-to-four');
    expect(found?.bits).toBe(0x7f000001);
  });

  it('finds nothing in an ordinary global address', () => {
    expect(embeddedIpv4({ family: 6, groups: groups(0x2606, 0x2800, 0x0220, 1) })).toBeUndefined();
  });
});

describe('reserved range lookup', () => {
  it('matches a /32 without relying on a 32 bit shift', () => {
    const hit = findReservedRange({ family: 4, bits: 0xffffffff });
    expect(hit?.range.cidr).toBe('255.255.255.255/32');
  });

  it('prefers the /32 over the /4 that also contains it', () => {
    expect(findReservedRange({ family: 4, bits: 0xfffffffe })?.range.cidr).toBe('240.0.0.0/4');
  });

  it('matches the shared address space but not the public address below it', () => {
    expect(findReservedRange({ family: 4, bits: (100 << 24) | (64 << 16) })?.range.cidr).toBe('100.64.0.0/10');
    expect(findReservedRange({ family: 4, bits: (100 << 24) | (63 << 16) })).toBeUndefined();
  });

  it('prefers the most specific of two overlapping IPv6 prefixes', () => {
    expect(findReservedRange({ family: 6, groups: groups(0, 0, 0, 0, 0, 0, 0, 1) })?.range.cidr).toBe('::1/128');
  });

  it('reports the embedded IPv4 hit rather than the wrapper', () => {
    const hit = findReservedRange({ family: 6, groups: groups(0, 0, 0, 0, 0, 0xffff, 0x7f00, 1) });
    expect(hit?.range.cidr).toBe('127.0.0.0/8');
    expect(hit?.via).toBe('ipv4-mapped');
    expect(describeReservedHit(hit!)).toContain('reached through');
  });

  it('falls back to the wrapper when the embedded address is public', () => {
    const hit = findReservedRange({ family: 6, groups: groups(0, 0, 0, 0, 0, 0xffff, 0x0808, 0x0808) });
    expect(hit?.range.cidr).toBe('::ffff:0:0/96');
    expect(hit?.via).toBe('direct');
  });

  it('leaves a public IPv4 address alone', () => {
    expect(findReservedRange({ family: 4, bits: 0x08080808 })).toBeUndefined();
  });

  it('publishes both range tables', () => {
    expect(RESERVED_IPV4.length).toBeGreaterThan(10);
    expect(RESERVED_IPV6.length).toBeGreaterThan(10);
  });
});

describe('special use names', () => {
  it('matches the exact name and any subdomain of it', () => {
    expect(findSpecialUseName('localhost')?.suffix).toBe('localhost');
    expect(findSpecialUseName('deep.sub.localhost')?.suffix).toBe('localhost');
  });

  it('does not match a name that merely ends with the same letters', () => {
    expect(findSpecialUseName('notlocalhost')).toBeUndefined();
    expect(findSpecialUseName('mylocal')).toBeUndefined();
  });
});

describe('the mapping and decoding steps that only the URL Standard performs', () => {
  it('lowercases ASCII', () => {
    const outcome = applyIdnaMapping('EXAMPLE');
    expect(outcome.status).toBe('ascii');
    if (outcome.status !== 'ascii') return;
    expect(outcome.mapped).toBe('example');
  });

  it('turns circled digits into ASCII digits and records the change', () => {
    const outcome = applyIdnaMapping('①②⑧');
    expect(outcome.status).toBe('ascii');
    if (outcome.status !== 'ascii') return;
    expect(outcome.mapped).toBe('128');
    expect(outcome.changes).toHaveLength(3);
  });

  it('turns three alternative full stops into ASCII dots', () => {
    const outcome = applyIdnaMapping('a。b．c｡d');
    expect(outcome.status).toBe('ascii');
    if (outcome.status !== 'ascii') return;
    expect(outcome.mapped).toBe('a.b.c.d');
  });

  it('deletes a soft hyphen', () => {
    const outcome = applyIdnaMapping('1\u00ad27');
    expect(outcome.status).toBe('ascii');
    if (outcome.status !== 'ascii') return;
    expect(outcome.mapped).toBe('127');
  });

  it('expands a digit with full stop into two characters', () => {
    const outcome = applyIdnaMapping('⒈');
    expect(outcome.status).toBe('ascii');
    if (outcome.status !== 'ascii') return;
    expect(outcome.mapped).toBe('1.');
  });

  it('reports a deviation character instead of choosing one of its two mappings', () => {
    const outcome = applyIdnaMapping('straße');
    expect(outcome.status).toBe('deviation');
  });

  it('reports an unmapped code point instead of passing it through', () => {
    const outcome = applyIdnaMapping('münchen');
    expect(outcome.status).toBe('unmapped');
    if (outcome.status !== 'unmapped') return;
    expect(outcome.codePoint).toBe(0x00fc);
  });

  it('decodes percent escapes byte by byte', () => {
    expect(percentDecode('%31%32%37.0.0.1')).toBe('127.0.0.1');
  });

  it('leaves a lone percent sign in place so the forbidden code point check can catch it', () => {
    expect(percentDecode('%zz')).toBe('%zz');
  });

  it('decodes a multi byte UTF-8 sequence', () => {
    expect(percentDecode('%C3%BC')).toBe('ü');
  });
});

describe('the dialect table', () => {
  it('names five grammars', () => {
    expect(DIALECTS).toHaveLength(5);
  });

  it('returns one reading per grammar, in table order', () => {
    const readings = readHost({ raw: 'example.org', inner: 'example.org', bracketed: false });
    expect(readings.map((reading) => reading.dialect)).toEqual(DIALECTS.map((dialect) => dialect.id));
  });

  it('marks the IPv4 only grammars out of scope for an IPv6 literal instead of refusing it', () => {
    const readings = readHost({ raw: '[::1]', inner: '::1', bracketed: true });
    const outOfScope = readings.filter((reading) => reading.kind === 'out-of-scope');
    expect(outOfScope.map((reading) => reading.dialect)).toEqual(['posix-aton', 'decimal-lenient']);
  });

  it('gives every reading a detail sentence, since the refusal messages are built from them', () => {
    for (const host of ['010.0.0.1', 'example.org', '999.999.999.999', '0x7f.0.0.1']) {
      for (const reading of readHost({ raw: host, inner: host, bracketed: false })) {
        expect(reading.detail.length).toBeGreaterThan(10);
        expect(reading.detail).not.toMatch(/[–—]/);
      }
    }
  });
});
