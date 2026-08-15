/**
 * inet-literal-atlas
 *
 * Read one host string under every documented address literal grammar at once, and refuse
 * it when the readings disagree or when any of them lands in a reserved range.
 */

import { classifyHost, type AcceptedHost, type ClassifyOptions, type RefusalCode } from './classify.js';
import type { Reading } from './dialects.js';

export {
  classifyHost,
  type AcceptedAddressHost,
  type AcceptedHost,
  type AcceptedNameHost,
  type ClassifyOptions,
  type HostVerdict,
  type RefusalCode,
  type RefusedHost,
} from './classify.js';

export {
  applyIdnaMapping,
  DIALECTS,
  percentDecode,
  readHost,
  type AddressReading,
  type DialectDescription,
  type DialectId,
  type HostInput,
  type MalformedReading,
  type MappingOutcome,
  type NameReading,
  type OutOfScopeReading,
  type Reading,
} from './dialects.js';

export {
  addressesEqual,
  describeAddress,
  embeddedIpv4,
  formatAddress,
  formatIpv4,
  formatIpv6,
  parseIpv6,
  type EmbeddedForm,
  type EmbeddedIpv4,
  type IpAddress,
  type Ipv4Address,
  type Ipv6Address,
  type Ipv6Groups,
  type Ipv6Parse,
} from './address.js';

export {
  describeReservedHit,
  findReservedRange,
  findSpecialUseName,
  RESERVED_IPV4,
  RESERVED_IPV6,
  SPECIAL_USE_NAMES,
  type ReservedHit,
  type ReservedRange,
  type ReservedScope,
  type SpecialUseName,
} from './reserved.js';

/**
 * Thrown by requireUnambiguousHost. The readings are attached so a caller can log which
 * grammar said what without having to reparse the host to find out.
 */
export class HostRefusedError extends Error {
  readonly code: RefusalCode;
  readonly host: string;
  readonly readings: readonly Reading[];

  constructor(host: string, code: RefusalCode, message: string, readings: readonly Reading[]) {
    super(message);
    this.name = 'HostRefusedError';
    this.code = code;
    this.host = host;
    this.readings = readings;
  }
}

/**
 * The throwing form, for call sites where continuing without a decision is not an option.
 * Returning the accepted host rather than a boolean is deliberate: a boolean invites the
 * caller to keep using the original string, and the original string is the ambiguous one.
 */
export function requireUnambiguousHost(input: string, options: ClassifyOptions = {}): AcceptedHost {
  const verdict = classifyHost(input, options);
  if (verdict.ok) return verdict;
  throw new HostRefusedError(input, verdict.code, verdict.message, verdict.readings);
}
