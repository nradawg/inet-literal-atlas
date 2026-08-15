# inet-literal-atlas

Read one host string under every documented address literal grammar at once, and refuse it when the readings disagree or when any of them lands in a reserved range.

```ts
import { classifyHost, requireUnambiguousHost } from 'inet-literal-atlas';

const verdict = classifyHost('010.0.0.1');
// verdict.ok      false
// verdict.code    'reserved-range'
// verdict.message names 10.0.0.0/8 and prints what each of the five grammars read

const host = requireUnambiguousHost('93.184.216.34');
// host.kind       'address'
// host.canonical  '93.184.216.34'
```

`classifyHost` returns a verdict. `requireUnambiguousHost` throws `HostRefusedError`, which carries the code, the host, and every grammar's reading.

## The reserved range check that never fires

Write the guard against the raw string and it looks finished:

```ts
if (host.startsWith('127.') || host === 'localhost') throw new Error('no loopback');
```

Every one of these is loopback to a browser, and not one of them starts with `127.`:

```
0x7f.0.0.1        hexadecimal octets
0x7f000001        one hexadecimal number
2130706433        one decimal number
017700000001      one octal number
0177.0.0.1        octal first octet
[::ffff:7f00:1]   IPv4 mapped IPv6
[2002:7f00:1::]   6to4
[64:ff9b::7f00:1] NAT64
```

So move the guard onto the parsed hostname. That looks like the fix, and it is where the second failure starts.

## The parsed hostname is a different string

The URL Standard runs IDNA mapping before it parses anything. `①②⑦.0.0.1` is a name made of circled digits until mapping turns those digits into `1`, `2` and `7`, and then it is loopback. The guard now depends on a mapping step, and a resolver working from the original labels does not perform it. A check written against the mapped output and a socket call written against the original string are checking two different hosts.

An IPv4 mapped literal does the same thing in the other direction. `[::ffff:127.0.0.1]` serializes to `[::ffff:7f00:1]`, because the URL Standard's IPv6 serializer never emits the dotted form. The parsed hostname does not contain the loopback octets in any spelling, and the socket still reaches loopback.

This module checks the range on the numeric value from every grammar, and it follows the IPv4 mapped, IPv4 compatible, 6to4 and NAT64 wrappers down to the IPv4 address the packet is delivered to. The refusal names that address rather than the wrapper:

```
posix-pton, rfc3986 and whatwg: 127.0.0.1 is inside 127.0.0.0/8 (loopback, RFC 1122),
reached through the IPv4 mapped suffix
```

## Leading zeros are the mirror image

`010.0.0.1` is where "parse it once, then check the range" stops being recoverable.

```
whatwg           reads the IPv4 address 8.0.0.1
rfc3986          treats it as the name "010.0.0.1" and sends it to the resolver
posix-aton       reads the IPv4 address 8.0.0.1
posix-pton       refuses it, because the octet "010" carries a leading zero, which
                 inet_pton refuses outright rather than reading as octal
decimal-lenient  reads the IPv4 address 10.0.0.1
```

The URL Standard reads a zero prefixed octet as octal, so it gets `8.0.0.1`, which is a public address that passes any range check. A stack that reads every part as decimal gets `10.0.0.1`, which is RFC 1918 private. `inet_pton` refuses the literal outright, so one hop returns an error while another connects. RFC 3986 has no fallback in the direction you want: a string that fails its `IPv4address` rule is simply a `reg-name`, so it goes to DNS.

There is no correct single answer to return here. Whichever value you check, another value is the one some hop will use. The module refuses, and the message prints all five readings so the split is visible rather than inferred.

## The five grammars

| id | grammar | where it runs |
| --- | --- | --- |
| `whatwg` | the URL Standard host parser | browsers, `fetch`, `new URL` |
| `rfc3986` | the RFC 3986 URI ABNF | URI validators, proxies, allow lists written against the grammar |
| `posix-aton` | legacy `inet_aton` | `gethostbyname`, curl, most C programs that predate `inet_pton` |
| `posix-pton` | strict `inet_pton` | modern socket code, Go `net.ParseIP`, Python `ipaddress` |
| `decimal-lenient` | decimal only, leading zeros ignored | several JavaScript and Java stacks |

Each reader gets the same string and is never told what the others said. A reading is one of four things: an address, a name to send to the resolver, a refusal, or "out of scope" for a grammar that has nothing to say (`inet_aton` about an IPv6 literal, for instance). Out of scope is not a vote, so an IPv6 literal is not treated as a disagreement just because two IPv4 only grammars stayed quiet.

The arbiter accepts only when every grammar that had something to say said the same thing. The refusal codes name the shape of the split:

| code | what happened |
| --- | --- |
| `value-disagreement` | two grammars produced two different addresses |
| `classification-disagreement` | one grammar produced an address, another produced a name or an error |
| `refusal-disagreement` | one grammar sends it to DNS, another refuses it outright |
| `name-disagreement` | the grammars agree it is a name, and disagree about which name |
| `reserved-range` | at least one reading lands in a reserved range |
| `reserved-name` | the name is under a special use suffix that never reaches public DNS |
| `ambiguous-name` | a single label, completed from a search list this module cannot see |
| `unusable-name` | a valid `reg-name` that no resolver will answer |
| `deviation-code-point` | an IDNA deviation character with two conforming mappings |
| `unmapped-code-point` | a code point outside the mapping table implemented here |
| `forbidden-code-point` | a space or control character, refused rather than trimmed |
| `malformed-framing` | the IP literal brackets do not pair up |
| `no-valid-reading` | nothing here is a literal or a name under any grammar |

## Two things the module will not do

**It will not trim.** A space or a control character in the host is refused, not stripped. Some stacks strip, some stop at the character, and some pass it through, and a stripped character can change the destination without changing the string you checked.

**It will not guess at IDNA.** The mapping table here covers ASCII case folding, the three alternative full stops, fullwidth digits and letters, circled digits, the digit-with-full-stop characters, and the soft hyphen: the entries that can turn a name into an address literal. Anything else outside ASCII is refused with `unmapped-code-point`, because a mapping this module does not know about could be exactly the one that produces a digit. The four IDNA deviation characters (`ß`, final sigma, ZWJ, ZWNJ) are refused separately, since transitional and nontransitional processing both conform and produce different names. Convert the host to its ASCII form with a full UTS 46 implementation first, and the ASCII form goes through normally.

## Policy versus ambiguity

`allowReservedScopes` lets a caller name the scopes it deliberately targets, for a service that really does talk to `192.168.0.0/16`. `allowSingleLabelNames` accepts a bare label when the search list belongs to you.

Neither option can waive a disagreement. `classifyHost('010.0.0.1', { allowReservedScopes: ['private'] })` still refuses, now with `value-disagreement`, because an ambiguous host has no correct answer to hand back whatever the policy is.

## Known limitations

**Names are classified, not resolved.** A name that passes here can still resolve to `127.0.0.1`, and it can resolve to something different on the second lookup. Pin the address you resolved and check that address before you connect. This module has nothing to say about DNS rebinding and cannot have.

**The IDNA table is a documented subset, not UTS 46.** It is chosen for the mappings that change classification. It will refuse plenty of perfectly ordinary internationalized names, and the fix is to convert them to Punycode first, which is the form that will be sent on the wire anyway.

**`decimal-lenient` models a behaviour rather than one named implementation.** Several stacks have read leading zeros as decimal at various versions, and some have since been fixed. Treat it as "a stack in your path might do this", not as a claim about any particular library today.

**IPv6 is parsed by a single shared parser.** The URL Standard, RFC 4291 and `inet_pton` agree on IPv6 spelling closely enough that implementing them separately would only produce five copies of the same answer. The disagreements this module exists to catch are all on the IPv4 side, or in the layers above the literal. Zone identifiers are refused rather than parsed, since a zone only has meaning on the machine that wrote it.

**Reserved range tables are static.** They cover the IANA special purpose registries as published, not any allow list or block list of your own. Nothing here knows about your VPC.

**Ports, schemes and userinfo are out of scope.** Pass the host on its own. Splitting a URL is where a different set of bugs lives.

## Test

```bash
npm install
npm test   # 123 tests: octal and hexadecimal octets, IDNA mapping, embedded IPv4, reserved ranges, framing
```

## License

MIT
