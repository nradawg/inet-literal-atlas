/**
 * The arbiter. It never picks a winner among the dialect readings: it accepts only when the
 * readings that apply all say the same thing, and it explains the split when they do not.
 */

import { formatAddress, type IpAddress } from './address.js';
import {
  applyIdnaMapping,
  percentDecode,
  readHost,
  type AddressReading,
  type HostInput,
  type NameReading,
  type Reading,
} from './dialects.js';
import {
  describeReservedHit,
  findReservedRange,
  findSpecialUseName,
  type ReservedHit,
  type ReservedScope,
} from './reserved.js';

export interface ClassifyOptions {
  /**
   * Reserved scopes the caller deliberately targets. Disagreement between dialects is never
   * waivable: an ambiguous host has no correct answer to return, whatever the policy is.
   */
  readonly allowReservedScopes?: readonly ReservedScope[];
  /** A name with no dot is completed from the resolver search list, so it is refused by default. */
  readonly allowSingleLabelNames?: boolean;
}

export type RefusalCode =
  | 'forbidden-code-point'
  | 'malformed-framing'
  | 'deviation-code-point'
  | 'unmapped-code-point'
  | 'reserved-range'
  | 'value-disagreement'
  | 'classification-disagreement'
  | 'refusal-disagreement'
  | 'name-disagreement'
  | 'unusable-name'
  | 'ambiguous-name'
  | 'reserved-name'
  | 'no-valid-reading';

export interface AcceptedAddressHost {
  readonly ok: true;
  readonly kind: 'address';
  readonly address: IpAddress;
  readonly canonical: string;
  /** Set only when the caller opted into the scope this address falls in. */
  readonly reserved?: ReservedHit;
  readonly readings: readonly Reading[];
}

export interface AcceptedNameHost {
  readonly ok: true;
  readonly kind: 'registered-name';
  readonly name: string;
  readonly canonical: string;
  readonly readings: readonly Reading[];
}

export type AcceptedHost = AcceptedAddressHost | AcceptedNameHost;

export interface RefusedHost {
  readonly ok: false;
  readonly code: RefusalCode;
  readonly message: string;
  readonly readings: readonly Reading[];
}

export type HostVerdict = AcceptedHost | RefusedHost;

function refuse(code: RefusalCode, message: string, readings: readonly Reading[] = []): RefusedHost {
  return { ok: false, code, message, readings };
}

function joinList(items: readonly string[]): string {
  if (items.length <= 1) return items[0] ?? '';
  return `${items.slice(0, -1).join(', ')} and ${items[items.length - 1] ?? ''}`;
}

function readingTable(readings: readonly Reading[]): string {
  const width = Math.max(...readings.map((reading) => reading.dialect.length)) + 2;
  return readings.map((reading) => `  ${reading.dialect.padEnd(width)}${reading.detail}`).join('\n');
}

function codePointLabel(codePoint: number): string {
  return `U+${codePoint.toString(16).toUpperCase().padStart(4, '0')}`;
}

// ---------------------------------------------------------------------------
// Input level checks that run before any dialect sees the string
// ---------------------------------------------------------------------------

function findControlCharacter(input: string): { readonly codePoint: number; readonly index: number } | undefined {
  for (let index = 0; index < input.length; index += 1) {
    const codePoint = input.charCodeAt(index);
    if (codePoint <= 0x20 || codePoint === 0x7f) return { codePoint, index };
  }
  return undefined;
}

interface Framing {
  readonly input?: HostInput;
  readonly error?: string;
}

/**
 * Brackets are URI framing rather than host syntax, so they are stripped once here and the
 * inner text goes to every dialect. Handling them per dialect would make "[::1]" look like a
 * disagreement between parsers that require brackets and socket calls that refuse them,
 * which is a fact about URI syntax and not about where the packet goes.
 */
function frameHost(raw: string): Framing {
  const opens = raw.startsWith('[');
  const closes = raw.endsWith(']');
  if (opens !== closes) {
    return {
      error:
        `The host ${JSON.stringify(raw)} uses only one of the two IP literal brackets. A bracketed host is exactly "[", an IPv6 address, and "]", with nothing outside them. ` +
        'A parser that tolerates the missing bracket and one that refuses it disagree about where the host even ends, so this is refused rather than repaired. ' +
        'Add the missing bracket, or pass the address without brackets at all.',
    };
  }
  const inner = opens && closes ? raw.slice(1, -1) : raw;
  if (inner.includes('[') || inner.includes(']')) {
    return {
      error:
        `The host ${JSON.stringify(raw)} contains a square bracket in a position where an IP literal cannot have one. ` +
        'Brackets delimit an IPv6 literal and appear nowhere else in a host, so a string like this is read differently by every parser that meets it. ' +
        'Remove the stray bracket.',
    };
  }
  return { input: { raw, inner, bracketed: opens && closes } };
}

const NAME_LABEL = /^[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?$/;

function checkNameShape(name: string): string | undefined {
  const trimmed = name.endsWith('.') ? name.slice(0, -1) : name;
  if (trimmed === '') return 'it is empty once the trailing dot is removed';
  if (trimmed.length > 253) {
    return `it is ${trimmed.length} characters long and a domain name stops at 253`;
  }
  for (const label of trimmed.split('.')) {
    if (label === '') return 'it contains an empty label, and no resolver can look that up';
    if (label.length > 63) {
      return `the label ${JSON.stringify(label)} is longer than the 63 character limit on a DNS label`;
    }
    if (!NAME_LABEL.test(label)) {
      return `the label ${JSON.stringify(label)} is not made of letters, digits, hyphens and underscores with a letter, digit or underscore at each end`;
    }
  }
  return undefined;
}

// ---------------------------------------------------------------------------
// classifyHost
// ---------------------------------------------------------------------------

export function classifyHost(input: string, options: ClassifyOptions = {}): HostVerdict {
  if (typeof input !== 'string') {
    throw new TypeError(
      'classifyHost takes the host as a string. Passing a URL object or a parsed structure hides the original spelling, and the original spelling is the only thing this module can compare grammars against.',
    );
  }
  if (input === '') {
    return refuse(
      'no-valid-reading',
      'The host is the empty string, which is not an address literal or a name under any grammar. Check the caller that produced it: an empty host usually means a URL was split on the wrong delimiter.',
    );
  }

  const control = findControlCharacter(input);
  if (control !== undefined) {
    return refuse(
      'forbidden-code-point',
      `The host ${JSON.stringify(input)} contains ${codePointLabel(control.codePoint)} at index ${control.index}. ` +
        'Spaces and control characters are never part of a host, and the stacks that meet them do different things: some strip them, some stop at them, and some pass them through. ' +
        'A stripped character can change the destination without changing the string you checked. Remove the character at the source instead of trimming it here.',
    );
  }

  const framing = frameHost(input);
  if (framing.error !== undefined || framing.input === undefined) {
    return refuse('malformed-framing', framing.error ?? '');
  }
  const host = framing.input;

  // Deviation and unmapped code points are decided before the dialects run, because the
  // question is not what one grammar does with the string, it is whether any grammar can be
  // predicted at all.
  if (!host.bracketed) {
    const mapping = applyIdnaMapping(percentDecode(host.inner));
    if (mapping.status === 'deviation') {
      return refuse(
        'deviation-code-point',
        `The host ${JSON.stringify(input)} contains ${codePointLabel(mapping.codePoint)} ${mapping.characterName}. ` +
          'IDNA calls that a deviation character: transitional processing maps it and nontransitional processing leaves it alone, and both are conforming, so two correct stacks build two different names out of this one string. ' +
          'Convert the host to its ASCII form with a full UTS 46 implementation and pass that instead, so the choice is recorded in the string rather than made by whichever library runs next.',
      );
    }
    if (mapping.status === 'unmapped') {
      return refuse(
        'unmapped-code-point',
        `The host ${JSON.stringify(input)} contains ${codePointLabel(mapping.codePoint)}, which is outside the subset of the UTS 46 mapping table this module implements. ` +
          'Guessing would be worse than refusing here: mapping can turn a character into an ASCII digit, and a host that looked like a name before mapping can be an address literal after it. ' +
          'Convert the host to its ASCII (Punycode) form with a full UTS 46 implementation and pass that instead.',
      );
    }
  }

  const readings = readHost(host);
  const addressReadings = readings.filter((reading): reading is AddressReading => reading.kind === 'address');
  const nameReadings = readings.filter((reading): reading is NameReading => reading.kind === 'registered-name');
  const refusedBy = readings.filter((reading) => reading.kind === 'malformed-literal');

  const allowedScopes = new Set<ReservedScope>(options.allowReservedScopes ?? []);

  if (addressReadings.length > 0) {
    const reservedVerdict = checkReserved(input, addressReadings, allowedScopes, readings);
    if (reservedVerdict !== undefined) return reservedVerdict;

    const byValue = new Map<string, string[]>();
    for (const reading of addressReadings) {
      const key = formatAddress(reading.address);
      byValue.set(key, [...(byValue.get(key) ?? []), reading.dialect]);
    }
    if (byValue.size > 1) {
      const spread = [...byValue.entries()].map(([value, dialects]) => `${value} under ${joinList(dialects.sort())}`);
      return refuse(
        'value-disagreement',
        `The host ${JSON.stringify(input)} names a different address depending on which grammar reads it: ${spread.join('; ')}. ` +
          'Whichever one you check, the other is the one some hop will connect to, so there is no single address this module can hand back. ' +
          'Here is how each grammar reads it:\n' +
          `${readingTable(readings)}\n` +
          'Rewrite the host as four decimal octets with no leading zeros, or refuse the request.',
        readings,
      );
    }

    if (nameReadings.length > 0 || refusedBy.length > 0) {
      const literalDialects = joinList(addressReadings.map((reading) => reading.dialect).sort());
      const dissent: string[] = [];
      if (nameReadings.length > 0) {
        dissent.push(`${joinList(nameReadings.map((reading) => reading.dialect).sort())} hand the same string to the resolver as a name`);
      }
      const distinctNames = [...new Set(nameReadings.map((reading) => reading.name))];
  if (distinctNames.length > 1) {
    const byName = new Map<string, string[]>();
    for (const reading of nameReadings) {
      byName.set(reading.name, [...(byName.get(reading.name) ?? []), reading.dialect]);
    }
    const spread = [...byName.entries()].map(
      ([value, dialects]) => `${joinList(dialects.sort())} look up ${JSON.stringify(value)}`,
    );
    return refuse(
      'name-disagreement',
      `The host ${JSON.stringify(input)} normalises to more than one name: ${spread.join('; ')}. ` +
        'Percent decoding and IDNA mapping happen in some stacks and not in others, so the name you check is not always the name that is looked up. ' +
        'Here is how each grammar reads it:\n' +
        `${readingTable(readings)}\n` +
        'Pass the name in the form it will actually be resolved in, which means already decoded and already converted to ASCII.',
      readings,
    );
  }

  if (refusedBy.length > 0) {
        dissent.push(`${joinList(refusedBy.map((reading) => reading.dialect).sort())} refuse it outright`);
      }
      return refuse(
        'classification-disagreement',
        `The host ${JSON.stringify(input)} is an address literal to some grammars and not to others: ${literalDialects} read ${formatAddress(addressReadings[0]?.address ?? { family: 4, bits: 0 })}, while ${joinList(dissent)}. ` +
          'One hop connects to a fixed address while another asks DNS where to go or returns an error, and the two outcomes have nothing to do with each other. ' +
          'Here is how each grammar reads it:\n' +
          `${readingTable(readings)}\n` +
          'Rewrite the host in a spelling every grammar reads the same way, which for IPv4 means four decimal octets with no leading zeros, and for IPv6 means a bracketed literal.',
        readings,
      );
    }

    const single = addressReadings[0];
    if (single === undefined) return refuse('no-valid-reading', 'no grammar produced a reading', readings);
    const hit = findReservedRange(single.address);
    return {
      ok: true,
      kind: 'address',
      address: single.address,
      canonical: host.bracketed ? `[${formatAddress(single.address)}]` : formatAddress(single.address),
      ...(hit === undefined ? {} : { reserved: hit }),
      readings,
    };
  }

  if (nameReadings.length === 0) {
    return refuse(
      'no-valid-reading',
      `The host ${JSON.stringify(input)} is not a well formed address literal or a usable name under any of the grammars this module checks. ` +
        'Here is how each grammar reads it:\n' +
        `${readingTable(readings)}\n` +
        'Fix the spelling at the source rather than letting a downstream parser decide what it meant.',
      readings,
    );
  }

  // Two stacks looking up two different names is reported ahead of a partial refusal,
  // because a lookup that already went out is worse news than an error that did not.
  const distinctNames = [...new Set(nameReadings.map((reading) => reading.name))];
  if (distinctNames.length > 1) {
    const byName = new Map<string, string[]>();
    for (const reading of nameReadings) {
      byName.set(reading.name, [...(byName.get(reading.name) ?? []), reading.dialect]);
    }
    const spread = [...byName.entries()].map(
      ([value, dialects]) => `${joinList(dialects.sort())} look up ${JSON.stringify(value)}`,
    );
    return refuse(
      'name-disagreement',
      `The host ${JSON.stringify(input)} normalises to more than one name: ${spread.join('; ')}. ` +
        'Percent decoding and IDNA mapping happen in some stacks and not in others, so the name you check is not always the name that is looked up. ' +
        'Here is how each grammar reads it:\n' +
        `${readingTable(readings)}\n` +
        'Pass the name in the form it will actually be resolved in, which means already decoded and already converted to ASCII.',
      readings,
    );
  }

  if (refusedBy.length > 0) {
    return refuse(
      'refusal-disagreement',
      `The host ${JSON.stringify(input)} is an ordinary name to ${joinList(nameReadings.map((reading) => reading.dialect).sort())} and a hard error to ${joinList(refusedBy.map((reading) => reading.dialect).sort())}. ` +
        'A host that only part of your stack rejects turns into a failure one hop in rather than at the edge, and the hop that accepted it has already sent the lookup. ' +
        'Here is how each grammar reads it:\n' +
        `${readingTable(readings)}\n` +
        'Refuse it here, where the error still belongs to the caller that sent it.',
      readings,
    );
  }

  const resolved = distinctNames[0] ?? '';
  const shapeProblem = checkNameShape(resolved);
  if (shapeProblem !== undefined) {
    return refuse(
      'unusable-name',
      `The host ${JSON.stringify(input)} parses as a name, but ${shapeProblem}. ` +
        'The URI grammar allows characters and shapes that DNS does not, so a string can be a valid reg-name and still be something no resolver will answer, which leaves each stack to invent its own handling. ' +
        'Use a name made of ordinary DNS labels, or an address literal.',
      readings,
    );
  }

  const withoutTrailingDot = resolved.endsWith('.') ? resolved.slice(0, -1) : resolved;
  const special = findSpecialUseName(withoutTrailingDot);
  if (special !== undefined) {
    return refuse(
      'reserved-name',
      `The host ${JSON.stringify(input)} is under the special use name ${JSON.stringify(special.suffix)} (${special.name}, ${special.reference}), where ${special.effect}. ` +
        'A range check on the resolved address does not help here, because the name never reaches public DNS and the address it produces depends on the machine running the lookup. ' +
        'Use a name that resolves in public DNS, or an address literal you have checked.',
      readings,
    );
  }

  if (!withoutTrailingDot.includes('.') && options.allowSingleLabelNames !== true) {
    return refuse(
      'ambiguous-name',
      `The host ${JSON.stringify(input)} is a single label with no dot, so the resolver completes it from the local search list before looking it up. ` +
        'The same string reaches a different machine on a different network, and the search list is not visible from here, so this module cannot say what it names. ' +
        'Pass a fully qualified name with at least two labels, or set allowSingleLabelNames if the search list is yours and you intend to depend on it.',
      readings,
    );
  }

  return { ok: true, kind: 'registered-name', name: resolved, canonical: resolved, readings };
}

function checkReserved(
  input: string,
  addressReadings: readonly AddressReading[],
  allowedScopes: ReadonlySet<ReservedScope>,
  readings: readonly Reading[],
): RefusedHost | undefined {
  const findings: { readonly dialect: string; readonly hit: ReservedHit }[] = [];
  for (const reading of addressReadings) {
    const hit = findReservedRange(reading.address);
    if (hit === undefined || allowedScopes.has(hit.range.scope)) continue;
    findings.push({ dialect: reading.dialect, hit });
  }
  if (findings.length === 0) return undefined;

  const grouped = new Map<string, string[]>();
  for (const finding of findings) {
    const description = describeReservedHit(finding.hit);
    grouped.set(description, [...(grouped.get(description) ?? []), finding.dialect]);
  }
  const lines = [...grouped.entries()].map(([description, dialects]) => `  ${joinList(dialects.sort())}: ${description}`);
  const scopes = [...new Set(findings.map((finding) => finding.hit.range.scope))];

  return refuse(
    'reserved-range',
    `The host ${JSON.stringify(input)} reaches a reserved address under at least one grammar:\n` +
      `${lines.join('\n')}\n` +
      'The host leaves this process as a string and is delivered by whichever grammar the next hop implements, so a reserved destination that only one grammar sees is still reachable. ' +
      'Checking the address that your own parser produced is exactly the mistake this refusal exists to catch. ' +
      'Here is how each grammar reads it:\n' +
      `${readingTable(readings)}\n` +
      `Refuse this host. If you deliberately target this range, pass allowReservedScopes: [${scopes.map((scope) => JSON.stringify(scope)).join(', ')}].`,
    readings,
  );
}
