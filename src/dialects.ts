/**
 * One reader per documented host grammar. Each reader answers the same question about the
 * same string and is never told what the others said, because the whole point of the module
 * is to compare independent answers rather than to build a single blended parser.
 */

import { TextDecoder, TextEncoder } from 'node:util';

import {
  describeAddress,
  ipv4,
  parseIpv6,
  type IpAddress,
} from './address.js';

export type DialectId = 'whatwg' | 'rfc3986' | 'posix-aton' | 'posix-pton' | 'decimal-lenient';

export interface DialectDescription {
  readonly id: DialectId;
  readonly title: string;
  readonly where: string;
}

export const DIALECTS: readonly DialectDescription[] = [
  {
    id: 'whatwg',
    title: 'the URL Standard host parser',
    where: 'browsers, fetch, new URL, and everything built on them',
  },
  {
    id: 'rfc3986',
    title: 'the RFC 3986 URI grammar',
    where: 'URI validators, proxies, and allow lists written against the ABNF',
  },
  {
    id: 'posix-aton',
    title: 'the legacy inet_aton grammar',
    where: 'gethostbyname, curl, and most C programs that predate inet_pton',
  },
  {
    id: 'posix-pton',
    title: 'the strict inet_pton grammar',
    where: 'modern socket code, Go net.ParseIP, and Python ipaddress',
  },
  {
    id: 'decimal-lenient',
    title: 'the decimal only grammar that ignores leading zeros',
    where: 'several JavaScript and Java stacks that read every part as decimal',
  },
];

export interface AddressReading {
  readonly dialect: DialectId;
  readonly kind: 'address';
  readonly address: IpAddress;
  readonly detail: string;
}

export interface NameReading {
  readonly dialect: DialectId;
  readonly kind: 'registered-name';
  /** Lowercased, and for the WHATWG reader also percent decoded and IDNA mapped. */
  readonly name: string;
  readonly detail: string;
}

export interface MalformedReading {
  readonly dialect: DialectId;
  readonly kind: 'malformed-literal';
  readonly detail: string;
}

export interface OutOfScopeReading {
  readonly dialect: DialectId;
  readonly kind: 'out-of-scope';
  readonly detail: string;
}

export type Reading = AddressReading | NameReading | MalformedReading | OutOfScopeReading;

export interface HostInput {
  readonly raw: string;
  /** The host with the IP literal brackets removed, if it had any. */
  readonly inner: string;
  readonly bracketed: boolean;
}

function address(dialect: DialectId, value: IpAddress): AddressReading {
  return { dialect, kind: 'address', address: value, detail: `reads ${describeAddress(value)}` };
}

function name(dialect: DialectId, value: string): NameReading {
  return {
    dialect,
    kind: 'registered-name',
    name: value,
    detail: `treats it as the name ${JSON.stringify(value)} and sends it to the resolver`,
  };
}

function malformed(dialect: DialectId, reason: string): MalformedReading {
  return { dialect, kind: 'malformed-literal', detail: `refuses it, because ${reason}` };
}

function outOfScope(dialect: DialectId, reason: string): OutOfScopeReading {
  return { dialect, kind: 'out-of-scope', detail: `has nothing to say, because ${reason}` };
}

// ---------------------------------------------------------------------------
// Shared numeric helpers
// ---------------------------------------------------------------------------

const MAX_UINT32 = 0xffffffff;
const POWERS_OF_256 = [1, 256, 65536, 16777216, 4294967296];

type NumberParse = { readonly ok: true; readonly value: number } | { readonly ok: false; readonly reason: string };

function digitValue(character: string, radix: number): number | undefined {
  let value: number;
  if (character >= '0' && character <= '9') value = character.charCodeAt(0) - 0x30;
  else if (character >= 'a' && character <= 'z') value = character.charCodeAt(0) - 0x57;
  else if (character >= 'A' && character <= 'Z') value = character.charCodeAt(0) - 0x37;
  else return undefined;
  return value < radix ? value : undefined;
}

/**
 * The C style number with radix taken from the prefix: "0x" means hexadecimal, a bare
 * leading zero means octal, anything else is decimal. This single production is the reason
 * "0177.0.0.1", "0x7f.0.0.1" and "2130706433" all name loopback to some stacks.
 *
 * `emptyAfterPrefix` is the one place where the URL Standard and inet_aton part company:
 * the URL Standard reads a bare "0x" as zero, while strtoul stops at the "x" and inet_aton
 * then refuses the trailing character.
 */
function parsePrefixedNumber(part: string, emptyAfterPrefix: 'zero' | 'reject'): NumberParse {
  if (part === '') return { ok: false, reason: 'a part of the literal is empty' };
  let radix = 10;
  let digits = part;
  if (part.length >= 2 && part[0] === '0') {
    const second = part[1];
    if (second === 'x' || second === 'X') {
      radix = 16;
      digits = part.slice(2);
    } else {
      radix = 8;
      digits = part.slice(1);
    }
  }
  if (digits === '') {
    if (emptyAfterPrefix === 'zero') return { ok: true, value: 0 };
    return { ok: false, reason: `${JSON.stringify(part)} carries a radix prefix with no digits after it` };
  }
  let value = 0;
  for (const character of digits) {
    const digit = digitValue(character, radix);
    if (digit === undefined) {
      return { ok: false, reason: `${JSON.stringify(part)} contains ${JSON.stringify(character)}, which is not a base ${radix} digit` };
    }
    value = value * radix + digit;
    // Capping here rather than at the end keeps the arithmetic inside the range where a
    // JavaScript number is exact, and every position rejects values this large anyway.
    if (value > MAX_UINT32) {
      return { ok: false, reason: `${JSON.stringify(part)} is larger than the 32 bits an IPv4 address has` };
    }
  }
  return { ok: true, value };
}

function parseDecimalNumber(part: string): NumberParse {
  if (part === '') return { ok: false, reason: 'a part of the literal is empty' };
  let value = 0;
  for (const character of part) {
    if (character < '0' || character > '9') {
      return { ok: false, reason: `${JSON.stringify(part)} contains ${JSON.stringify(character)}, which is not a decimal digit` };
    }
    value = value * 10 + (character.charCodeAt(0) - 0x30);
    if (value > MAX_UINT32) {
      return { ok: false, reason: `${JSON.stringify(part)} is larger than the 32 bits an IPv4 address has` };
    }
  }
  return { ok: true, value };
}

type CombineResult = { readonly ok: true; readonly bits: number } | { readonly ok: false; readonly reason: string };

/**
 * The short forms: one part is the whole 32 bit value, two parts are a byte plus 24 bits,
 * and so on. Every grammar that accepts short forms combines them the same way.
 */
function combineParts(numbers: readonly number[]): CombineResult {
  if (numbers.length < 1 || numbers.length > 4) {
    return { ok: false, reason: `an IPv4 literal has one to four dot separated parts and this one has ${numbers.length}` };
  }
  for (let index = 0; index < numbers.length - 1; index += 1) {
    const part = numbers[index] ?? 0;
    if (part > 255) {
      return { ok: false, reason: `part ${index + 1} of the literal is ${part}, and every part except the last must fit in one byte` };
    }
  }
  const last = numbers[numbers.length - 1] ?? 0;
  const ceiling = POWERS_OF_256[5 - numbers.length] ?? 0;
  if (last >= ceiling) {
    return {
      ok: false,
      reason: `the final part is ${last}, and with ${numbers.length} parts it has to stay below ${ceiling}`,
    };
  }
  let bits = last;
  for (let index = 0; index < numbers.length - 1; index += 1) {
    bits += (numbers[index] ?? 0) * (POWERS_OF_256[3 - index] ?? 0);
  }
  return { ok: true, bits: bits >>> 0 };
}

// ---------------------------------------------------------------------------
// IDNA mapping
// ---------------------------------------------------------------------------

export type MappingOutcome =
  | { readonly status: 'ascii'; readonly mapped: string; readonly changes: readonly string[] }
  | { readonly status: 'deviation'; readonly codePoint: number; readonly characterName: string }
  | { readonly status: 'unmapped'; readonly codePoint: number };

/**
 * The four deviation characters. Transitional IDNA processing maps them, nontransitional
 * processing leaves them alone, and both are conforming, so one string genuinely produces
 * two different names depending on which side of the transition a stack was written on.
 */
const DEVIATION_CHARACTERS = new Map<number, string>([
  [0x00df, 'LATIN SMALL LETTER SHARP S'],
  [0x03c2, 'GREEK SMALL LETTER FINAL SIGMA'],
  [0x200c, 'ZERO WIDTH NON-JOINER'],
  [0x200d, 'ZERO WIDTH JOINER'],
]);

function hex(codePoint: number): string {
  return `U+${codePoint.toString(16).toUpperCase().padStart(4, '0')}`;
}

/**
 * A deliberately small slice of the UTS 46 mapping table: the entries that can turn a name
 * into an address literal, plus ASCII case folding. Anything else outside ASCII is refused
 * rather than guessed, because a mapping this module does not know about could be exactly
 * the one that produces a digit.
 */
function mapCodePoint(codePoint: number): string | undefined {
  if (codePoint >= 0x41 && codePoint <= 0x5a) return String.fromCodePoint(codePoint + 0x20);
  if (codePoint < 0x80) return String.fromCodePoint(codePoint);
  if (codePoint === 0x00ad) return '';
  if (codePoint === 0x3002 || codePoint === 0xff0e || codePoint === 0xff61) return '.';
  if (codePoint >= 0xff10 && codePoint <= 0xff19) return String.fromCharCode(0x30 + (codePoint - 0xff10));
  if (codePoint >= 0xff21 && codePoint <= 0xff3a) return String.fromCharCode(0x61 + (codePoint - 0xff21));
  if (codePoint >= 0xff41 && codePoint <= 0xff5a) return String.fromCharCode(0x61 + (codePoint - 0xff41));
  if (codePoint >= 0x2460 && codePoint <= 0x2468) return String.fromCharCode(0x31 + (codePoint - 0x2460));
  if (codePoint === 0x24ea) return '0';
  if (codePoint >= 0x2488 && codePoint <= 0x2490) return `${String.fromCharCode(0x31 + (codePoint - 0x2488))}.`;
  return undefined;
}

export function applyIdnaMapping(input: string): MappingOutcome {
  const changes: string[] = [];
  let mapped = '';
  for (const character of input) {
    const codePoint = character.codePointAt(0) ?? 0;
    const deviation = DEVIATION_CHARACTERS.get(codePoint);
    if (deviation !== undefined) return { status: 'deviation', codePoint, characterName: deviation };
    const replacement = mapCodePoint(codePoint);
    if (replacement === undefined) return { status: 'unmapped', codePoint };
    if (replacement !== character) {
      changes.push(`${hex(codePoint)} became ${JSON.stringify(replacement)}`);
    }
    mapped += replacement;
  }
  return { status: 'ascii', mapped, changes };
}

// ---------------------------------------------------------------------------
// Percent decoding
// ---------------------------------------------------------------------------

function isHexByte(byte: number): boolean {
  return (
    (byte >= 0x30 && byte <= 0x39) ||
    (byte >= 0x41 && byte <= 0x46) ||
    (byte >= 0x61 && byte <= 0x66)
  );
}

/**
 * The URL Standard decodes the host before it maps it, and it is lenient: a "%" that is not
 * followed by two hexadecimal digits stays where it is and is caught later as a forbidden
 * code point. Decoding is byte oriented, so a percent escape can produce a non-ASCII
 * character that then goes through IDNA mapping.
 */
export function percentDecode(input: string): string {
  if (!input.includes('%')) return input;
  const bytes = new TextEncoder().encode(input);
  const out: number[] = [];
  for (let index = 0; index < bytes.length; index += 1) {
    const byte = bytes[index] ?? 0;
    const high = bytes[index + 1];
    const low = bytes[index + 2];
    if (byte !== 0x25 || high === undefined || low === undefined || !isHexByte(high) || !isHexByte(low)) {
      out.push(byte);
      continue;
    }
    out.push(Number.parseInt(String.fromCharCode(high, low), 16));
    index += 2;
  }
  return new TextDecoder('utf-8').decode(new Uint8Array(out));
}

// ---------------------------------------------------------------------------
// whatwg
// ---------------------------------------------------------------------------

const FORBIDDEN_DOMAIN_CHARACTERS = new Set([
  '\u0000', '\t', '\n', '\r', ' ', '#', '/', ':', '<', '>', '?', '@', '[', '\\', ']', '^', '|', '%', '\u007f',
]);

/**
 * The URL Standard commits to the IPv4 parser when the last label looks numeric, and it
 * does not fall back to treating the host as a name if that parse then fails. That is why
 * "999.999.999.999" is a hard error to a browser and an ordinary name to RFC 3986.
 */
function endsInANumber(host: string): boolean {
  const parts = host.split('.');
  if (parts.length > 1 && parts[parts.length - 1] === '') parts.pop();
  const last = parts[parts.length - 1];
  if (last === undefined || last === '') return false;
  if (/^[0-9]+$/.test(last)) return true;
  return parsePrefixedNumber(last, 'zero').ok;
}

function readWhatwgIpv4(host: string): CombineResult {
  const parts = host.split('.');
  if (parts.length > 1 && parts[parts.length - 1] === '') parts.pop();
  if (parts.length > 4) {
    return { ok: false, reason: `an IPv4 literal has at most four dot separated parts and this one has ${parts.length}` };
  }
  const numbers: number[] = [];
  for (const part of parts) {
    const parsed = parsePrefixedNumber(part, 'zero');
    if (!parsed.ok) return { ok: false, reason: parsed.reason };
    numbers.push(parsed.value);
  }
  return combineParts(numbers);
}

function readWhatwg(input: HostInput): Reading {
  if (input.bracketed) {
    const parsed = parseIpv6(input.inner);
    return parsed.ok ? address('whatwg', parsed.address) : malformed('whatwg', parsed.reason);
  }
  const decoded = percentDecode(input.inner);
  const mapping = applyIdnaMapping(decoded);
  if (mapping.status === 'deviation') {
    return malformed('whatwg', `${hex(mapping.codePoint)} is an IDNA deviation character and has two conforming mappings`);
  }
  if (mapping.status === 'unmapped') {
    return malformed('whatwg', `${hex(mapping.codePoint)} is outside the mapping table this module implements`);
  }
  const host = mapping.mapped;
  for (const character of host) {
    if (FORBIDDEN_DOMAIN_CHARACTERS.has(character)) {
      return malformed('whatwg', `${JSON.stringify(character)} is a forbidden domain code point`);
    }
  }
  if (host === '') return malformed('whatwg', 'the host is empty once it has been decoded and mapped');
  if (!endsInANumber(host)) {
    const reading = name('whatwg', host);
    if (mapping.changes.length === 0) return reading;
    return { ...reading, detail: `${reading.detail} after IDNA mapping (${mapping.changes.join(', ')})` };
  }
  const parsed = readWhatwgIpv4(host);
  if (!parsed.ok) return malformed('whatwg', parsed.reason);
  const reading = address('whatwg', ipv4(parsed.bits));
  if (mapping.changes.length === 0) return reading;
  return { ...reading, detail: `${reading.detail} after IDNA mapping (${mapping.changes.join(', ')})` };
}

// ---------------------------------------------------------------------------
// rfc3986
// ---------------------------------------------------------------------------

const DEC_OCTET = /^(?:[0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])$/;
const REG_NAME_CHARACTER = /^[A-Za-z0-9\-._~!$&'()*+,;=]$/;

function isRegName(text: string): boolean {
  for (let index = 0; index < text.length; index += 1) {
    const character = text[index] ?? '';
    if (character === '%') {
      const high = text[index + 1];
      const low = text[index + 2];
      if (high === undefined || low === undefined || !/^[0-9A-Fa-f]$/.test(high) || !/^[0-9A-Fa-f]$/.test(low)) {
        return false;
      }
      index += 2;
      continue;
    }
    if (!REG_NAME_CHARACTER.test(character)) return false;
  }
  return true;
}

/**
 * RFC 3986 has no fallback in the other direction: a string that fails the IPv4address rule
 * is simply a reg-name, so "010.0.0.1" and "2130706433" are names to be resolved rather than
 * literals to be refused. That is the quietest disagreement in the whole set.
 */
function readRfc3986(input: HostInput): Reading {
  if (input.bracketed) {
    if (/^[vV][0-9A-Fa-f]+\./.test(input.inner)) {
      return malformed('rfc3986', 'an IPvFuture literal names an address family that has never been defined');
    }
    const parsed = parseIpv6(input.inner);
    return parsed.ok ? address('rfc3986', parsed.address) : malformed('rfc3986', parsed.reason);
  }
  if (input.inner === '') return malformed('rfc3986', 'the host is empty');
  const parts = input.inner.split('.');
  if (parts.length === 4 && parts.every((part) => DEC_OCTET.test(part))) {
    const numbers = parts.map((part) => Number(part));
    const [a, b, c, d] = numbers;
    return address('rfc3986', ipv4((((a ?? 0) << 24) | ((b ?? 0) << 16) | ((c ?? 0) << 8) | (d ?? 0)) >>> 0));
  }
  if (isRegName(input.inner)) return name('rfc3986', input.inner.toLowerCase());
  return malformed('rfc3986', 'it is neither an IPv4address nor a valid reg-name under the RFC 3986 grammar');
}

// ---------------------------------------------------------------------------
// posix-aton
// ---------------------------------------------------------------------------

function readPosixAton(input: HostInput): Reading {
  if (input.bracketed || input.inner.includes(':')) {
    return outOfScope('posix-aton', 'inet_aton only reads IPv4 literals');
  }
  const parts = input.inner.split('.');
  const numbers: number[] = [];
  for (const part of parts) {
    const parsed = parsePrefixedNumber(part, 'reject');
    // Anything that is not a number in every position is not a literal at all, and the
    // legacy path hands it straight to the resolver instead of raising an error.
    if (!parsed.ok) return name('posix-aton', input.inner.toLowerCase());
    numbers.push(parsed.value);
  }
  const combined = combineParts(numbers);
  return combined.ok ? address('posix-aton', ipv4(combined.bits)) : malformed('posix-aton', combined.reason);
}

// ---------------------------------------------------------------------------
// posix-pton
// ---------------------------------------------------------------------------

const DOTTED_DIGITS = /^[0-9.]+$/;

function readPosixPton(input: HostInput): Reading {
  if (input.bracketed || input.inner.includes(':')) {
    const parsed = parseIpv6(input.inner);
    return parsed.ok ? address('posix-pton', parsed.address) : malformed('posix-pton', parsed.reason);
  }
  if (!DOTTED_DIGITS.test(input.inner)) return name('posix-pton', input.inner.toLowerCase());
  const parts = input.inner.split('.');
  if (parts.length !== 4) {
    return malformed('posix-pton', `inet_pton requires exactly four octets and this literal has ${parts.length}`);
  }
  for (const part of parts) {
    if (part.length > 1 && part[0] === '0') {
      return malformed('posix-pton', `the octet ${JSON.stringify(part)} carries a leading zero, which inet_pton refuses outright rather than reading as octal`);
    }
    if (!DEC_OCTET.test(part)) {
      return malformed('posix-pton', `the octet ${JSON.stringify(part)} is not a decimal number between 0 and 255`);
    }
  }
  const [a, b, c, d] = parts.map((part) => Number(part));
  return address('posix-pton', ipv4((((a ?? 0) << 24) | ((b ?? 0) << 16) | ((c ?? 0) << 8) | (d ?? 0)) >>> 0));
}

// ---------------------------------------------------------------------------
// decimal-lenient
// ---------------------------------------------------------------------------

/**
 * The grammar that reads every part as decimal and quietly discards leading zeros. It is
 * the exact mirror of the URL Standard: where the URL Standard reads "010" as octal eight,
 * this reads it as ten, and both stacks connect somewhere without raising anything.
 */
function readDecimalLenient(input: HostInput): Reading {
  if (input.bracketed || input.inner.includes(':')) {
    return outOfScope('decimal-lenient', 'the stacks with this behaviour only handle IPv4 literals');
  }
  if (!DOTTED_DIGITS.test(input.inner)) return name('decimal-lenient', input.inner.toLowerCase());
  const parts = input.inner.split('.');
  const numbers: number[] = [];
  for (const part of parts) {
    const parsed = parseDecimalNumber(part);
    if (!parsed.ok) return malformed('decimal-lenient', parsed.reason);
    numbers.push(parsed.value);
  }
  const combined = combineParts(numbers);
  return combined.ok ? address('decimal-lenient', ipv4(combined.bits)) : malformed('decimal-lenient', combined.reason);
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

const READERS: Readonly<Record<DialectId, (input: HostInput) => Reading>> = {
  whatwg: readWhatwg,
  rfc3986: readRfc3986,
  'posix-aton': readPosixAton,
  'posix-pton': readPosixPton,
  'decimal-lenient': readDecimalLenient,
};

export function readHost(input: HostInput): readonly Reading[] {
  return DIALECTS.map((dialect) => READERS[dialect.id](input));
}
