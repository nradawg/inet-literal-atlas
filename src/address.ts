/**
 * Numeric address values, plus the one IPv6 literal parser that every dialect shares.
 *
 * The dialects differ wildly about IPv4 spelling and agree almost completely about
 * IPv6 spelling, so IPv6 lives here once instead of being reimplemented per dialect.
 */

export type Ipv6Groups = readonly [number, number, number, number, number, number, number, number];

export interface Ipv4Address {
  readonly family: 4;
  /** Unsigned 32 bit value. A dotted quad never needs more than that. */
  readonly bits: number;
}

export interface Ipv6Address {
  readonly family: 6;
  readonly groups: Ipv6Groups;
}

export type IpAddress = Ipv4Address | Ipv6Address;

export function ipv4(bits: number): Ipv4Address {
  return { family: 4, bits: bits >>> 0 };
}

export function groups6(
  a = 0,
  b = 0,
  c = 0,
  d = 0,
  e = 0,
  f = 0,
  g = 0,
  h = 0,
): Ipv6Groups {
  return [a, b, c, d, e, f, g, h];
}

export function ipv6(groups: Ipv6Groups): Ipv6Address {
  return { family: 6, groups };
}

export function formatIpv4(bits: number): string {
  const value = bits >>> 0;
  return [(value >>> 24) & 0xff, (value >>> 16) & 0xff, (value >>> 8) & 0xff, value & 0xff].join('.');
}

/** RFC 5952 canonical form: lowercase, no leading zeros, longest zero run compressed. */
export function formatIpv6(groups: Ipv6Groups): string {
  const parts = groups.map((group) => group.toString(16));
  let bestStart = -1;
  let bestLength = 0;
  let runStart = -1;
  let runLength = 0;
  groups.forEach((group, index) => {
    if (group !== 0) {
      runStart = -1;
      runLength = 0;
      return;
    }
    if (runStart < 0) runStart = index;
    runLength += 1;
    if (runLength > bestLength) {
      bestLength = runLength;
      bestStart = runStart;
    }
  });
  // A single zero group is written out in full: "::" is only worth using for a run of two.
  if (bestLength < 2) return parts.join(':');
  const head = parts.slice(0, bestStart).join(':');
  const tail = parts.slice(bestStart + bestLength).join(':');
  return `${head}::${tail}`;
}

export function formatAddress(address: IpAddress): string {
  return address.family === 4 ? formatIpv4(address.bits) : formatIpv6(address.groups);
}

export function describeAddress(address: IpAddress): string {
  return address.family === 4
    ? `the IPv4 address ${formatIpv4(address.bits)}`
    : `the IPv6 address ${formatIpv6(address.groups)}`;
}

export function addressesEqual(left: IpAddress, right: IpAddress): boolean {
  if (left.family === 4 && right.family === 4) return left.bits === right.bits;
  if (left.family === 6 && right.family === 6) {
    return left.groups.every((group, index) => group === right.groups[index]);
  }
  return false;
}

export type EmbeddedForm = 'ipv4-mapped' | 'ipv4-compatible' | 'nat64-well-known' | 'six-to-four';

export interface EmbeddedIpv4 {
  readonly bits: number;
  readonly form: EmbeddedForm;
  /** Human readable name of the wrapper, used verbatim in refusal messages. */
  readonly label: string;
}

/**
 * Several IPv6 prefixes carry an IPv4 destination inside them. The packet ends up at the
 * embedded IPv4 address, but the canonical IPv6 text does not contain the dotted quad any
 * more, so a substring check on the serialized host sees nothing to object to.
 */
export function embeddedIpv4(address: Ipv6Address): EmbeddedIpv4 | undefined {
  const g = address.groups;
  const lowHalf = (g[6] << 16) | g[7];
  const allZero = g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0;
  if (allZero && g[5] === 0xffff) {
    return { bits: lowHalf >>> 0, form: 'ipv4-mapped', label: 'the IPv4 mapped suffix' };
  }
  // ::0 and ::1 are the unspecified and loopback addresses, not embedded IPv4 addresses.
  if (allZero && g[5] === 0 && (lowHalf >>> 0) > 1) {
    return { bits: lowHalf >>> 0, form: 'ipv4-compatible', label: 'the deprecated IPv4 compatible suffix' };
  }
  if (g[0] === 0x0064 && g[1] === 0xff9b && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) {
    return { bits: lowHalf >>> 0, form: 'nat64-well-known', label: 'the NAT64 well known prefix 64:ff9b::/96' };
  }
  if (g[0] === 0x2002) {
    return { bits: (((g[1] << 16) | g[2]) >>> 0), form: 'six-to-four', label: 'the 6to4 prefix 2002::/16' };
  }
  return undefined;
}

export type Ipv6Parse =
  | { readonly ok: true; readonly address: Ipv6Address }
  | { readonly ok: false; readonly reason: string };

function isAsciiDigit(character: string | undefined): boolean {
  return character !== undefined && character >= '0' && character <= '9';
}

function hexValue(character: string): number | undefined {
  if (character >= '0' && character <= '9') return character.charCodeAt(0) - 0x30;
  if (character >= 'a' && character <= 'f') return character.charCodeAt(0) - 0x57;
  if (character >= 'A' && character <= 'F') return character.charCodeAt(0) - 0x37;
  return undefined;
}

/**
 * The IPv6 parser from the URL Standard, which matches inet_pton and the RFC 4291 ABNF on
 * every input this module cares about, including the rejection of leading zeros inside a
 * trailing dotted quad.
 */
export function parseIpv6(input: string): Ipv6Parse {
  if (input.includes('%')) {
    return {
      ok: false,
      reason:
        'this IPv6 literal carries a zone identifier after "%", and a zone identifier only has meaning on the machine that wrote it, so it cannot be checked or forwarded',
    };
  }
  const pieces = [0, 0, 0, 0, 0, 0, 0, 0];
  let pieceIndex = 0;
  let compress: number | null = null;
  let pointer = 0;
  const at = (offset = 0): string | undefined => input[pointer + offset];

  if (at() === ':') {
    if (at(1) !== ':') {
      return { ok: false, reason: 'an IPv6 literal may start with a colon only as part of the "::" marker' };
    }
    pointer += 2;
    pieceIndex += 1;
    compress = pieceIndex;
  }

  while (at() !== undefined) {
    if (pieceIndex === 8) {
      return { ok: false, reason: 'an IPv6 literal holds exactly eight 16 bit groups and this one carries more' };
    }
    if (at() === ':') {
      if (compress !== null) {
        return {
          ok: false,
          reason:
            'an IPv6 literal may use the "::" marker at most once, because a second one leaves the count of omitted zero groups undetermined',
        };
      }
      pointer += 1;
      pieceIndex += 1;
      compress = pieceIndex;
      continue;
    }
    let value = 0;
    let length = 0;
    for (;;) {
      const character = at();
      if (length >= 4 || character === undefined) break;
      const digit = hexValue(character);
      if (digit === undefined) break;
      value = value * 16 + digit;
      pointer += 1;
      length += 1;
    }
    if (at() === '.') {
      if (length === 0) {
        return { ok: false, reason: 'a dotted quad inside an IPv6 literal must start with a digit' };
      }
      pointer -= length;
      if (pieceIndex > 6) {
        return { ok: false, reason: 'a dotted quad inside an IPv6 literal needs the last two groups and they are already used' };
      }
      let numbersSeen = 0;
      while (at() !== undefined) {
        let octet: number | null = null;
        if (numbersSeen > 0) {
          if (at() === '.' && numbersSeen < 4) pointer += 1;
          else return { ok: false, reason: 'the dotted quad inside this IPv6 literal is not four parts separated by single dots' };
        }
        if (!isAsciiDigit(at())) {
          return { ok: false, reason: 'the dotted quad inside this IPv6 literal contains a part that is not decimal' };
        }
        while (isAsciiDigit(at())) {
          const digit = Number(at());
          if (octet === null) octet = digit;
          // A part that already read a zero cannot grow: "0" is the only spelling of zero,
          // and "010" is refused here exactly as inet_pton refuses it.
          else if (octet === 0) {
            return { ok: false, reason: 'an octet inside the dotted quad of this IPv6 literal carries a leading zero' };
          } else octet = octet * 10 + digit;
          if (octet > 255) {
            return { ok: false, reason: 'an octet inside the dotted quad of this IPv6 literal is greater than 255' };
          }
          pointer += 1;
        }
        pieces[pieceIndex] = (pieces[pieceIndex] ?? 0) * 256 + (octet ?? 0);
        numbersSeen += 1;
        if (numbersSeen === 2 || numbersSeen === 4) pieceIndex += 1;
      }
      if (numbersSeen !== 4) {
        return { ok: false, reason: 'the dotted quad inside this IPv6 literal does not have four parts' };
      }
      break;
    }
    if (at() === ':') {
      pointer += 1;
      if (at() === undefined) {
        return { ok: false, reason: 'this IPv6 literal ends in a single colon, which leaves the last group missing' };
      }
    } else if (at() !== undefined) {
      return { ok: false, reason: `this IPv6 literal contains ${JSON.stringify(at() ?? '')} where a colon or a hexadecimal digit was required` };
    }
    pieces[pieceIndex] = value;
    pieceIndex += 1;
  }

  if (compress !== null) {
    let swaps = pieceIndex - compress;
    pieceIndex = 7;
    while (pieceIndex !== 0 && swaps > 0) {
      const high = pieces[pieceIndex] ?? 0;
      const low = pieces[compress + swaps - 1] ?? 0;
      pieces[pieceIndex] = low;
      pieces[compress + swaps - 1] = high;
      pieceIndex -= 1;
      swaps -= 1;
    }
  } else if (pieceIndex !== 8) {
    return { ok: false, reason: 'this IPv6 literal has fewer than eight groups and no "::" marker to say which ones were omitted' };
  }

  const [p0, p1, p2, p3, p4, p5, p6, p7] = pieces;
  return {
    ok: true,
    address: ipv6(groups6(p0 ?? 0, p1 ?? 0, p2 ?? 0, p3 ?? 0, p4 ?? 0, p5 ?? 0, p6 ?? 0, p7 ?? 0)),
  };
}
