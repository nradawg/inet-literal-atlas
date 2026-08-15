/**
 * Reserved address ranges, and the lookup that follows an IPv6 wrapper down to the IPv4
 * address it actually delivers to.
 */

import {
  embeddedIpv4,
  formatAddress,
  groups6,
  ipv4,
  type IpAddress,
  type Ipv6Groups,
  type EmbeddedForm,
} from './address.js';

export type ReservedScope =
  | 'unspecified'
  | 'loopback'
  | 'private'
  | 'shared'
  | 'link-local'
  | 'unique-local'
  | 'special-purpose'
  | 'documentation'
  | 'benchmarking'
  | 'multicast'
  | 'relay'
  | 'broadcast'
  | 'future-use';

export interface ReservedRange {
  readonly cidr: string;
  readonly scope: ReservedScope;
  readonly name: string;
  readonly reference: string;
}

interface Ipv4Prefix extends ReservedRange {
  readonly base: number;
  readonly length: number;
}

interface Ipv6Prefix extends ReservedRange {
  readonly base: Ipv6Groups;
  readonly length: number;
}

function v4(
  cidr: string,
  base: number,
  length: number,
  scope: ReservedScope,
  name: string,
  reference: string,
): Ipv4Prefix {
  return { cidr, base: base >>> 0, length, scope, name, reference };
}

function octets(a: number, b: number, c: number, d: number): number {
  return ((a << 24) | (b << 16) | (c << 8) | d) >>> 0;
}

const IPV4_PREFIXES: readonly Ipv4Prefix[] = [
  v4('0.0.0.0/8', octets(0, 0, 0, 0), 8, 'unspecified', 'this network', 'RFC 1122'),
  v4('10.0.0.0/8', octets(10, 0, 0, 0), 8, 'private', 'private use', 'RFC 1918'),
  v4('100.64.0.0/10', octets(100, 64, 0, 0), 10, 'shared', 'carrier grade NAT shared space', 'RFC 6598'),
  v4('127.0.0.0/8', octets(127, 0, 0, 0), 8, 'loopback', 'loopback', 'RFC 1122'),
  v4('169.254.0.0/16', octets(169, 254, 0, 0), 16, 'link-local', 'link local', 'RFC 3927'),
  v4('172.16.0.0/12', octets(172, 16, 0, 0), 12, 'private', 'private use', 'RFC 1918'),
  v4('192.0.0.0/24', octets(192, 0, 0, 0), 24, 'special-purpose', 'IETF protocol assignments', 'RFC 6890'),
  v4('192.0.2.0/24', octets(192, 0, 2, 0), 24, 'documentation', 'documentation TEST-NET-1', 'RFC 5737'),
  v4('192.88.99.0/24', octets(192, 88, 99, 0), 24, 'relay', 'deprecated 6to4 relay anycast', 'RFC 7526'),
  v4('192.168.0.0/16', octets(192, 168, 0, 0), 16, 'private', 'private use', 'RFC 1918'),
  v4('198.18.0.0/15', octets(198, 18, 0, 0), 15, 'benchmarking', 'network benchmarking', 'RFC 2544'),
  v4('198.51.100.0/24', octets(198, 51, 100, 0), 24, 'documentation', 'documentation TEST-NET-2', 'RFC 5737'),
  v4('203.0.113.0/24', octets(203, 0, 113, 0), 24, 'documentation', 'documentation TEST-NET-3', 'RFC 5737'),
  v4('224.0.0.0/4', octets(224, 0, 0, 0), 4, 'multicast', 'multicast', 'RFC 5771'),
  v4('240.0.0.0/4', octets(240, 0, 0, 0), 4, 'future-use', 'reserved for future use', 'RFC 1112'),
  v4('255.255.255.255/32', octets(255, 255, 255, 255), 32, 'broadcast', 'limited broadcast', 'RFC 8190'),
];

function v6(
  cidr: string,
  base: Ipv6Groups,
  length: number,
  scope: ReservedScope,
  name: string,
  reference: string,
): Ipv6Prefix {
  return { cidr, base, length, scope, name, reference };
}

const IPV6_PREFIXES: readonly Ipv6Prefix[] = [
  v6('::/128', groups6(), 128, 'unspecified', 'unspecified address', 'RFC 4291'),
  v6('::1/128', groups6(0, 0, 0, 0, 0, 0, 0, 1), 128, 'loopback', 'loopback', 'RFC 4291'),
  v6('::/96', groups6(), 96, 'special-purpose', 'deprecated IPv4 compatible addresses', 'RFC 4291'),
  v6('::ffff:0:0/96', groups6(0, 0, 0, 0, 0, 0xffff), 96, 'special-purpose', 'IPv4 mapped addresses', 'RFC 4291'),
  v6('64:ff9b::/96', groups6(0x0064, 0xff9b), 96, 'special-purpose', 'IPv4 to IPv6 translation', 'RFC 6052'),
  v6('64:ff9b:1::/48', groups6(0x0064, 0xff9b, 0x0001), 48, 'special-purpose', 'local IPv4 to IPv6 translation', 'RFC 8215'),
  v6('100::/64', groups6(0x0100), 64, 'special-purpose', 'discard only address block', 'RFC 6666'),
  v6('2001::/23', groups6(0x2001), 23, 'special-purpose', 'IETF protocol assignments', 'RFC 2928'),
  v6('2001:db8::/32', groups6(0x2001, 0x0db8), 32, 'documentation', 'documentation', 'RFC 3849'),
  v6('2002::/16', groups6(0x2002), 16, 'relay', '6to4', 'RFC 3056'),
  v6('fc00::/7', groups6(0xfc00), 7, 'unique-local', 'unique local addresses', 'RFC 4193'),
  v6('fe80::/10', groups6(0xfe80), 10, 'link-local', 'link local unicast', 'RFC 4291'),
  v6('ff00::/8', groups6(0xff00), 8, 'multicast', 'multicast', 'RFC 4291'),
];

export const RESERVED_IPV4: readonly ReservedRange[] = IPV4_PREFIXES;
export const RESERVED_IPV6: readonly ReservedRange[] = IPV6_PREFIXES;

function ipv4Matches(bits: number, prefix: Ipv4Prefix): boolean {
  if (prefix.length === 0) return true;
  // Shifting by 32 is a no op in JavaScript, so /32 is compared directly instead.
  if (prefix.length === 32) return (bits >>> 0) === prefix.base;
  return ((bits ^ prefix.base) >>> (32 - prefix.length)) === 0;
}

function ipv6Matches(groups: Ipv6Groups, prefix: Ipv6Prefix): boolean {
  let remaining = prefix.length;
  for (let index = 0; index < 8 && remaining > 0; index += 1) {
    const take = Math.min(16, remaining);
    const shift = 16 - take;
    const left = (groups[index] ?? 0) >>> shift;
    const right = (prefix.base[index] ?? 0) >>> shift;
    if (left !== right) return false;
    remaining -= take;
  }
  return true;
}

function longestIpv4Match(bits: number): Ipv4Prefix | undefined {
  let best: Ipv4Prefix | undefined;
  for (const prefix of IPV4_PREFIXES) {
    if (!ipv4Matches(bits, prefix)) continue;
    if (best === undefined || prefix.length > best.length) best = prefix;
  }
  return best;
}

function longestIpv6Match(groups: Ipv6Groups): Ipv6Prefix | undefined {
  let best: Ipv6Prefix | undefined;
  for (const prefix of IPV6_PREFIXES) {
    if (!ipv6Matches(groups, prefix)) continue;
    if (best === undefined || prefix.length > best.length) best = prefix;
  }
  return best;
}

export interface ReservedHit {
  readonly range: ReservedRange;
  /** The address that actually landed in the range, which may be an embedded IPv4 address. */
  readonly address: IpAddress;
  readonly via: 'direct' | EmbeddedForm;
  /** Naming the wrapper, empty for a direct hit, so messages can explain how the packet gets there. */
  readonly through: string;
}

/**
 * The embedded IPv4 address is checked before the IPv6 prefix itself. Both checks refuse
 * an IPv4 mapped literal, but reporting the loopback hit rather than the "IPv4 mapped
 * addresses" hit is the difference between a message that names the destination and one
 * that names the wrapper.
 */
export function findReservedRange(address: IpAddress): ReservedHit | undefined {
  if (address.family === 4) {
    const match = longestIpv4Match(address.bits);
    return match === undefined ? undefined : { range: match, address, via: 'direct', through: '' };
  }
  const embedded = embeddedIpv4(address);
  if (embedded !== undefined) {
    const inner = ipv4(embedded.bits);
    const match = longestIpv4Match(inner.bits);
    if (match !== undefined) {
      return { range: match, address: inner, via: embedded.form, through: embedded.label };
    }
  }
  const match = longestIpv6Match(address.groups);
  return match === undefined ? undefined : { range: match, address, via: 'direct', through: '' };
}

export function describeReservedHit(hit: ReservedHit): string {
  const target = `${formatAddress(hit.address)} is inside ${hit.range.cidr} (${hit.range.name}, ${hit.range.reference})`;
  return hit.via === 'direct' ? target : `${target}, reached through ${hit.through}`;
}

export interface SpecialUseName {
  readonly suffix: string;
  readonly name: string;
  readonly reference: string;
  readonly effect: string;
}

/**
 * Names that never reach public DNS. A resolver is required to answer some of these
 * locally, so a name check that only looks at address literals lets them straight through.
 */
export const SPECIAL_USE_NAMES: readonly SpecialUseName[] = [
  {
    suffix: 'localhost',
    name: 'localhost',
    reference: 'RFC 6761',
    effect: 'resolvers are required to answer it with a loopback address without asking DNS',
  },
  { suffix: 'local', name: 'mDNS', reference: 'RFC 6762', effect: 'it is answered by multicast DNS on the local link' },
  { suffix: 'home.arpa', name: 'home networks', reference: 'RFC 8375', effect: 'it names a host on the local home network' },
  { suffix: 'internal', name: 'internal', reference: 'ICANN reserved', effect: 'it is reserved for private internal networks' },
  { suffix: 'alt', name: 'alternative namespace', reference: 'RFC 9476', effect: 'it is resolved outside DNS by some other protocol' },
  { suffix: 'onion', name: 'Tor', reference: 'RFC 7686', effect: 'it is resolved by the Tor network rather than DNS' },
  { suffix: 'test', name: 'testing', reference: 'RFC 6761', effect: 'it is reserved for testing and never delegated' },
  { suffix: 'invalid', name: 'invalid', reference: 'RFC 6761', effect: 'it is guaranteed never to resolve' },
  { suffix: 'example', name: 'documentation', reference: 'RFC 6761', effect: 'it is reserved for documentation' },
  { suffix: 'in-addr.arpa', name: 'IPv4 reverse lookup', reference: 'RFC 1035', effect: 'it is a reverse lookup name, not a host to connect to' },
  { suffix: 'ip6.arpa', name: 'IPv6 reverse lookup', reference: 'RFC 3596', effect: 'it is a reverse lookup name, not a host to connect to' },
];

/** `name` is already lowercased and stripped of any trailing dot. */
export function findSpecialUseName(name: string): SpecialUseName | undefined {
  for (const entry of SPECIAL_USE_NAMES) {
    if (name === entry.suffix || name.endsWith(`.${entry.suffix}`)) return entry;
  }
  return undefined;
}
