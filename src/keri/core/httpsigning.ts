/**
 * The KERI profile of RFC 9421 HTTP Message Signatures, version 1.2.1
 * (https://github.com/bakobo/fiki/blob/keri-profile-v1.2.1/docs/keri-profile.md):
 * the client side of it, which is all Signify does: signing requests, to KERIA
 * or to any third party, and verifying the responses KERIA signs. "Profile
 * §N" below cites a section of that version.
 *
 * {@link ./httpsig.ts} builds the RFC 9421 signature base; this module adds
 * what the profile decides on top of it: the covered components a signature
 * must include, `keyid` as the signer's AID, Ed25519 only, freshness, and one
 * neutral refusal code per failure, checked in a fixed order so every
 * implementation of the profile refuses a given message with the same code.
 *
 * The profile keeps the legacy Signify scheme alive beside it, and
 * {@link SignedHeaderAuthenticator} still speaks it, unchanged. This module
 * only recognizes a legacy response ({@link detectMode}), to refuse it as the
 * answer to a canonical request.
 */
import libsodium from 'libsodium-wrappers-sumo';
import { ed25519 } from '@noble/curves/ed25519';
import {
    ByteSequence,
    Dictionary,
    Item,
    Parameters,
    isByteSequence,
    isInnerList,
    parseDictionary,
    serializeDictionary,
    serializeItem,
} from 'structured-headers';
import { fromByteArray } from 'base64-js';
import { Signer } from './signer.ts';
import { Verfer } from './verfer.ts';
import { MtrDex } from './matter.ts';
import { b } from './core.ts';
import { decodeBase64Url, encodeBase64Url } from './base64.ts';
import { designature } from '../end/ending.ts';
import { Cigar } from './cigar.ts';
import { Siger } from './siger.ts';
import { Tholder } from './tholder.ts';
import type { KeyState } from './keyState.ts';
import {
    ComponentIdentifier,
    HTTPSIG_REQUEST_DERIVED,
    HttpSigError,
    HttpSigHeaders,
    HttpSigRequest,
    HttpSigResponse,
    bodyBytes,
    byteSequenceBytes,
    normalizeComponent,
    componentIdentity,
    contentDigest,
    isAbsoluteUrl,
    isHeadersLike,
    matchContentDigest,
    parseContentDigest,
    signatureBase,
    signatureParameters,
} from './httpsig.ts';

/**
 * The refusal codes of profile §9, in the order §9 first lists them. A
 * canonical message with several defects is refused with the first check of
 * §9 that fails; `malformed-key` and `insufficient-coverage` each have a
 * second place in that order. `uncovered-body` is the one signer-side code.
 */
export const HTTPSIG_REFUSAL_CODES = [
    'unauthenticated',
    'missing-signature',
    'missing-signature-input',
    'malformed-signature',
    'mode-mismatch',
    'malformed-signature-input',
    'malformed-signature-label',
    'missing-signature-label',
    'malformed-signature-value',
    'duplicate-component',
    'unsupported-component',
    'insufficient-coverage',
    'malformed-key',
    'unknown-key',
    'unsupported-signer',
    'unsupported-algorithm',
    'missing-component',
    'signature-mismatch',
    'signature-stale',
    'signature-expired',
    'malformed-digest',
    'digest-mismatch',
    'uncovered-body',
] as const;

/**
 * A neutral refusal code of profile §9. `unauthenticated` reports an unsigned
 * 401 answering a canonical request (profile §8): the caller learns that
 * authentication failed, and the response body is not trusted.
 */
export type HttpSigCode = (typeof HTTPSIG_REFUSAL_CODES)[number];

/**
 * A message refused under the profile. `code` is the neutral code, which is
 * what the shared vectors and every other implementation name refusals by.
 */
export class HttpSigRefusal extends HttpSigError {
    /** The profile §9 refusal code. */
    declare readonly code: HttpSigCode;

    /**
     * @param code The profile §9 refusal code; it also leads the message.
     * @param message What was refused, and why.
     */
    constructor(code: HttpSigCode, message: string) {
        super(`${code}: ${message}`, code);
        this.name = 'HttpSigRefusal';
    }
}

function refuse(code: HttpSigCode, message: string): never {
    throw new HttpSigRefusal(code, message);
}

/** Canonical mode is this profile; legacy is the scheme deployed before it. */
export type HttpSigMode = 'canonical' | 'legacy';

/** The minimum covered set of a request (profile §3). */
export const HTTPSIG_REQUEST_MINIMUM: readonly string[] = [
    '@method',
    '@path',
    '@query',
];

/**
 * What a signer covers by default: the minimum set plus `@authority`
 * (profile §3), and `content-digest` when there is a body.
 */
export const HTTPSIG_REQUEST_DEFAULT: readonly string[] = [
    '@method',
    '@authority',
    '@path',
    '@query',
];

/**
 * The freshness window a client applies to responses (profile §6). Both
 * fields are optional; a value that is not a positive integer is a caller
 * error (`Error`), not a refusal.
 */
export interface HttpSigPolicy {
    /** Seconds a signature stays fresh after `created`. Default 300; positive. */
    maxAge?: number;
    /** Tolerated clock skew in seconds. Default 60; positive. */
    skew?: number;
}

/**
 * Seconds since the epoch, or a clock that returns them. It must be a finite
 * number; a fractional part is rounded down (profile §6).
 */
export type HttpSigClock = number | (() => number);

/** A key lookup result: a key, or nothing when the verifier holds no KEL. */
export type HttpSigKeyLookup =
    | Verfer
    | null
    | undefined
    | Promise<Verfer | null | undefined>;

/**
 * Resolves a transferable AID to its single effective signing key (profile
 * §7, R1 and R4). Return `null` or `undefined` for an AID the verifier holds
 * no KEL for. To refuse a key state, throw an {@link HttpSigRefusal}, such as
 * `unsupported-signer` for a state without a single effective signer
 * ({@link effectiveKeyIndex}). A non-transferable `B` keyid is never passed
 * to it: its key is the prefix.
 */
export type HttpSigKeyResolver = (keyid: string) => HttpSigKeyLookup;

/**
 * The request a response answers, with the content that was actually sent.
 * {@link verifyResponse} refuses, as a caller error, a request whose content
 * is not known.
 */
export interface HttpSigSentRequest extends HttpSigRequest {
    /**
     * The content exactly as sent: empty bytes, `''` or `null` when the
     * request had none. `undefined` means not known, which is an error
     * wherever a response is bound to the request.
     */
    body?: Uint8Array | string | null;
}

/** What verifying a response established. */
export interface HttpSigVerified {
    /** The signer's AID, the `keyid` parameter. */
    keyid: string;
    /** The signature's label in Signature-Input and Signature. */
    label: string;
    /** Signature parameters in wire order. */
    params: Parameters;
    /** Covered components, serialized, such as `"@path";req`. */
    components: string[];
    /** The key that verified the signature. */
    verfer: Verfer;
    /** The signature base that was verified. */
    base: string;
}

/** The header fields a signer adds to a message. */
export interface HttpSigSignedFields {
    'Content-Digest'?: string;
    'Signature-Input': string;
    Signature: string;
}

/** Arguments to {@link signRequest}. */
export interface HttpSigSignRequestArgs {
    /** The method exactly as it will go on the wire. */
    method: string;
    /**
     * The absolute target URL, exactly as it will be sent: `@path` and
     * `@query` are taken from it unnormalized (profile §2). `fetch()` sends
     * the WHATWG serialization, so for a request that `fetch()` will send,
     * pass `new URL(url).href` here and to `fetch()`, or a `Request`'s `url`.
     */
    url: string;
    /** The request's headers. A covered field must be among them. */
    headers?: HttpSigHeaders;
    /** The content exactly as it will be sent; `null` or empty for none. */
    body?: Uint8Array | string | null;
    /** An Ed25519 signer. */
    signer: Signer;
    /** The signer's AID, qb64 (profile §7, R1). */
    keyid: string;
    /** Signature label. Default `signify`. */
    label?: string;
    /**
     * Covered components. Default {@link HTTPSIG_REQUEST_DEFAULT}, plus
     * `content-digest` when the body is non-empty.
     */
    components?: ComponentIdentifier[];
    /** The `created` parameter, in seconds since the epoch. Default now. */
    created?: number;
    /** The optional `expires` parameter, in seconds since the epoch. */
    expires?: number;
    /** Default: 128 random bits, base64url. `null` omits the nonce. */
    nonce?: string | null;
    /** Default `ed25519`. `null` omits the parameter; anything else is refused. */
    alg?: string | null;
    /** The optional `tag` parameter (RFC 9421 §2.3). */
    tag?: string;
}

/** Arguments to {@link verifyResponse}. */
export interface HttpSigVerifyResponseArgs {
    /** The response's status code, covered as `@status`. */
    status: number;
    /** The response's headers. */
    headers: HttpSigHeaders;
    /** The response content exactly as received; `null` or empty for none. */
    body: Uint8Array | string | null;
    /**
     * The request this response answers, as the client sent it, with
     * `body` the content sent (empty or `null` for none). A `body` left
     * `undefined` is an error.
     */
    request: HttpSigSentRequest;
    /** The AID the client expects to be talking to (profile §7, R1). */
    keyid: string;
    /** Resolves a transferable `keyid` to its key; unused for a `B` keyid. */
    resolver?: HttpSigKeyResolver;
    /** The freshness window. Default profile §6. */
    policy?: HttpSigPolicy;
    /** The client's clock. Default the system clock. */
    now?: HttpSigClock;
}

const SIGNATURE = 'signature';
const SIGNATURE_INPUT = 'signature-input';
const CONTENT_DIGEST = 'content-digest';
/** The label the legacy scheme already used, so both modes name it alike. */
const DEFAULT_LABEL = 'signify';
const ED25519 = 'ed25519';
/** The profile §6 freshness window: maxAge seconds, plus skew either way. */
const DEFAULT_MAX_AGE = 300;
const DEFAULT_SKEW = 60;

/**
 * The signature parameters of RFC 9421 §2.3. Any other parameter in a
 * received Signature-Input is refused as malformed-signature-input.
 */
const SIGNATURE_PARAMS = new Set([
    'created',
    'expires',
    'nonce',
    'alg',
    'keyid',
    'tag',
]);
const REQUEST_DIGEST = '"content-digest";req';
/**
 * What every response must cover (profile §3): its status and the request
 * it answers. {@link responseMinimum} adds the digests a body calls for.
 */
const RESPONSE_MINIMUM = [
    '"@status"',
    '"@method";req',
    '"@path";req',
    '"@query";req',
];

/**
 * keripy's `PreDex`, the prefix derivation codes an AID may carry, with the
 * size of the raw value each encodes (profile §7, R1).
 */
const PREFIX_CODES: ReadonlyMap<string, number> = new Map([
    ['B', 32],
    ['D', 32],
    ['E', 32],
    ['F', 32],
    ['G', 32],
    ['H', 32],
    ['I', 32],
    ['0D', 64],
    ['0E', 64],
    ['0F', 64],
    ['0G', 64],
    ['1AAA', 33],
    ['1AAB', 33],
    ['1AAI', 33],
    ['1AAJ', 33],
    ['1AAC', 57],
    ['1AAD', 57],
    ['1AAE', 114],
]);

/** Non-transferable prefix codes: Ed25519, secp256k1, Ed448, secp256r1. */
const NON_TRANSFERABLE = new Set<string>(['B', '1AAA', '1AAC', '1AAI']);
const ED25519_KEY_CODES = new Set<string>([MtrDex.Ed25519, MtrDex.Ed25519N]);

/**
 * The prefix code and raw value of a well-formed AID, or null (profile §7,
 * R1): the canonical qb64 spelling of one of {@link PREFIX_CODES}. The raw
 * value is padded in front with zero bytes to a multiple of three,
 * base64url-encoded, and the code written over the characters the padding
 * became, so re-encoding gives back the keyid exactly.
 */
function parsePrefix(keyid: string): { code: string; raw: Uint8Array } | null {
    const size = /^[A-Za-z]/.test(keyid) ? 1 : keyid[0] === '0' ? 2 : 4;
    const code = keyid.slice(0, size);
    const length = PREFIX_CODES.get(code);
    if (length === undefined) return null;
    const pad = (3 - (length % 3)) % 3;
    if (keyid.length !== ((pad + length) * 4) / 3 + size - pad) return null;
    const body = keyid.slice(size);
    if (!/^[A-Za-z0-9_-]*$/.test(body)) return null;
    const decoded = decodeBase64Url('A'.repeat(pad) + body);
    const raw = decoded.slice(pad);
    const spelled = encodeBase64Url(
        Uint8Array.from([...new Uint8Array(pad), ...raw])
    ).slice(pad);
    return code + spelled === keyid ? { code, raw } : null;
}

/**
 * Whether 32 bytes are the canonical encoding of a point of Ed25519's
 * prime-order subgroup other than the identity (profile §7, R1): what
 * libsodium's `crypto_core_ed25519_is_valid_point` accepts. A point of small
 * order, or of mixed order (a subgroup point plus a torsion component), is
 * not, and no seed yields one.
 */
function primeOrderKey(raw: Uint8Array): boolean {
    try {
        const point = ed25519.ExtendedPoint.fromHex(raw);
        return !point.isSmallOrder() && point.isTorsionFree();
    } catch {
        return false;
    }
}

type Target = 'request' | 'response';

/**
 * Header fields as a `Headers` of this realm, copied unless they already are
 * one, so that every lookup is case-insensitive.
 */
function toHeaders(headers: HttpSigHeaders | undefined): Headers {
    if (typeof Headers !== 'undefined' && headers instanceof Headers) {
        return headers;
    }
    const out = new Headers();
    if (isHeadersLike(headers)) {
        // A Headers from another realm or a polyfill.
        headers.forEach((value, name) => out.append(name, value));
        return out;
    }
    for (const [name, value] of Object.entries(headers ?? {})) {
        for (const v of Array.isArray(value) ? value : [value]) {
            out.append(name, v);
        }
    }
    return out;
}

/**
 * Refuse, as a caller error, a `maxAge` or `skew` that is not a positive
 * integer (profile §6).
 */
export function checkPolicy(policy: HttpSigPolicy): void {
    for (const key of ['maxAge', 'skew'] as const) {
        const value = policy[key];
        if (value !== undefined && !(Number.isInteger(value) && value > 0)) {
            throw new Error(`Policy ${key} must be a positive integer.`);
        }
    }
}

/**
 * Refuse, as a caller error, a clock that is neither a number nor a function,
 * or a number that is not finite. A NaN or infinite `now` would make every
 * freshness comparison false and so pass every message.
 */
function checkClock(now: unknown): void {
    if (now === undefined || typeof now === 'function') return;
    if (typeof now !== 'number' || !Number.isFinite(now)) {
        throw new Error(
            `now must be a finite number of seconds since the epoch, or a function returning one; got ${String(now)}.`
        );
    }
}

/** The verifier's clock in whole seconds, rounded down (profile §6). */
function nowSeconds(now: HttpSigClock | undefined): number {
    const t = typeof now === 'function' ? now() : (now ?? Date.now() / 1000);
    if (typeof t !== 'number' || !Number.isFinite(t)) {
        throw new Error(
            `The clock must return a finite number of seconds since the epoch; it returned ${String(t)}.`
        );
    }
    return Math.floor(t);
}

function identities(items: Item[]): Set<string> {
    return new Set(items.map(componentIdentity));
}

/** So that the signer refuses a bad component with a profile code. */
function normalizeOrRefuse(component: ComponentIdentifier): Item {
    try {
        return normalizeComponent(component);
    } catch (e) {
        if (e instanceof HttpSigError && e.code !== undefined) {
            refuse(e.code as HttpSigCode, e.message);
        }
        throw e;
    }
}

/**
 * The legacy signature members of a Signature value, by label. The legacy
 * parser accepts any kind and leaves the members of a kind other than CESR
 * as strings, which carry no signature to verify, so such a header is not
 * the legacy form of profile §8 and this throws.
 */
function legacyMarkers(signature: string): Map<string, Siger | Cigar> {
    const [signage] = designature(signature);
    const markers = signage.markers as Map<string, unknown>;
    for (const [label, marker] of markers) {
        if (!(marker instanceof Siger || marker instanceof Cigar)) {
            throw new Error(
                `Signature member ${label} is not a CESR signature (kind ${signage.kind}).`
            );
        }
    }
    return markers as Map<string, Siger | Cigar>;
}

/**
 * Tell canonical from legacy by the Signature header (profile §8): an RFC
 * 8941 Dictionary whose every member is a Byte Sequence is canonical; a
 * header the legacy parser accepts is legacy; anything else is refused as
 * `malformed-signature`.
 */
export function detectMode(signature: string): HttpSigMode {
    try {
        const dict = parseDictionary(signature);
        if (
            dict.size > 0 &&
            Array.from(dict.values()).every(
                (member) => !isInnerList(member) && isByteSequence(member[0])
            )
        ) {
            return 'canonical';
        }
    } catch {
        // Not a Dictionary; try the legacy form.
    }
    try {
        legacyMarkers(signature);
        return 'legacy';
    } catch {
        // Neither form.
    }
    refuse(
        'malformed-signature',
        'The Signature header is neither an RFC 8941 Dictionary of Byte Sequences nor the legacy form.'
    );
}

/** Returned by {@link parseCanonical} once the header checks pass. */
interface CanonicalSignature {
    label: string;
    items: Item[];
    params: Parameters;
    signature: Uint8Array;
}

/**
 * The name of a `created` or `expires` signature parameter written as an RFC
 * 8941 Decimal, or null. The parser reads `1700000000.0` as the number it
 * equals, so the raw text is the only place the difference shows; a Decimal
 * is not an Integer (profile §4). Strings are blanked first, so that a
 * parameter spelled inside one is not read, and only the parameters after an
 * Inner List's closing parenthesis are signature parameters.
 */
function decimalParameter(input: string): string | null {
    const text = input.replace(/"(?:[^"\\]|\\.)*"/g, '""');
    for (const [, params] of text.matchAll(
        /\)((?:;[ ]*[a-z*][a-z0-9_.*-]*(?:=[^;,]*)?)*)/g
    )) {
        const decimal = /;[ ]*(created|expires)=[ ]*-?[0-9]+\./.exec(params);
        if (decimal !== null) return decimal[1];
    }
    return null;
}

/** The header checks of §9, steps 6 to 9, for a canonical message. */
function parseCanonical(signature: string, input: string): CanonicalSignature {
    if (input.replace(/^[ \t]+|[ \t]+$/g, '') === '') {
        refuse(
            'malformed-signature-input',
            'Signature-Input is empty, which is malformed rather than absent.'
        );
    }
    let inputs: Dictionary;
    try {
        inputs = parseDictionary(input);
    } catch (e) {
        refuse(
            'malformed-signature-input',
            `Signature-Input is not an RFC 8941 Dictionary: ${(e as Error).message}`
        );
    }
    for (const [label, member] of inputs) {
        if (!isInnerList(member)) {
            refuse(
                'malformed-signature-input',
                `Signature-Input member "${label}" is not an Inner List.`
            );
        }
        const [items, params] = member;
        for (const [name] of items) {
            if (typeof name !== 'string') {
                refuse(
                    'malformed-signature-input',
                    `A component identifier in "${label}" is not a String.`
                );
            }
            if (name === '' || name !== name.toLowerCase()) {
                refuse(
                    'malformed-signature-input',
                    `Component name "${name}" must be non-empty and lowercase.`
                );
            }
        }
        for (const [key, value] of params) {
            if (!SIGNATURE_PARAMS.has(key)) {
                refuse(
                    'malformed-signature-input',
                    `"${key}" is not a signature parameter of the profile.`
                );
            }
            const integer = key === 'created' || key === 'expires';
            if (
                integer
                    ? typeof value !== 'number' || !Number.isInteger(value)
                    : typeof value !== 'string'
            ) {
                refuse(
                    'malformed-signature-input',
                    `Signature parameter "${key}" must be ${integer ? 'an Integer' : 'a String'}.`
                );
            }
        }
        for (const required of ['created', 'keyid']) {
            if (!params.has(required)) {
                refuse(
                    'malformed-signature-input',
                    `Signature parameter "${required}" is required.`
                );
            }
        }
    }
    const decimal = decimalParameter(input);
    if (decimal !== null) {
        refuse(
            'malformed-signature-input',
            `Signature parameter "${decimal}" is a Decimal; it must be an Integer.`
        );
    }
    const signatures = parseDictionary(signature);
    if (inputs.size !== 1 || signatures.size !== 1) {
        refuse(
            'malformed-signature-label',
            `Canonical mode carries exactly one signature; Signature-Input has ${inputs.size} and Signature ${signatures.size}.`
        );
    }
    const [label, member] = inputs.entries().next().value as [
        string,
        [Item[], Parameters],
    ];
    const sigMember = signatures.get(label);
    if (sigMember === undefined) {
        refuse(
            'missing-signature-label',
            `Signature has no member for the label "${label}".`
        );
    }
    const value = (sigMember as Item)[0] as ByteSequence;
    const raw = byteSequenceBytes(value);
    if (raw === null) {
        refuse(
            'malformed-signature-value',
            `The signature for "${label}" is not valid base64.`
        );
    }
    if (raw.length !== 64) {
        refuse(
            'malformed-signature-value',
            `An Ed25519 signature is 64 bytes, not ${raw.length}.`
        );
    }
    return { label, items: member[0], params: member[1], signature: raw };
}

/** Duplicate and unsupported components (§9), each over the whole list. */
function checkComponents(items: Item[], target: Target): void {
    const seen = new Set<string>();
    for (const item of items) {
        const id = componentIdentity(item);
        if (seen.has(id)) {
            refuse(
                'duplicate-component',
                `${serializeItem(item)} is covered more than once.`
            );
        }
        seen.add(id);
    }
    for (const item of items) {
        const [name, params] = item as [string, Parameters];
        const shown = serializeItem(item);
        for (const [key, value] of params) {
            if (key !== 'req' || value !== true) {
                refuse(
                    'unsupported-component',
                    `${shown}: the only component parameter supported is req.`
                );
            }
        }
        const req = params.has('req');
        if (req && target === 'request') {
            refuse(
                'unsupported-component',
                `${shown}: req is valid only in a response.`
            );
        }
        if (!name.startsWith('@')) continue;
        if (name === '@status') {
            if (target === 'request' || req) {
                refuse(
                    'unsupported-component',
                    `${shown}: @status is valid only for the response itself.`
                );
            }
        } else if (HTTPSIG_REQUEST_DERIVED.has(name)) {
            if (target === 'response' && !req) {
                refuse(
                    'unsupported-component',
                    `${shown}: in a response a request component must carry req.`
                );
            }
        } else {
            refuse(
                'unsupported-component',
                `${shown}: the derived component ${name} is not supported by the profile.`
            );
        }
    }
}

/** Refuse as insufficient-coverage a signature missing a minimum component (profile §3). */
function checkCoverage(
    items: Item[],
    required: readonly ComponentIdentifier[]
): void {
    const covered = identities(items);
    for (const component of required) {
        const item = normalizeComponent(component);
        if (!covered.has(componentIdentity(item))) {
            refuse(
                'insufficient-coverage',
                `${serializeItem(item)} is in the minimum covered set and is not covered.`
            );
        }
    }
}

/**
 * The content of the request a response answers, which the caller must
 * supply as sent (profile §3): without it, neither the response minimum nor
 * the request's `Content-Digest` can be checked. A caller error, not a
 * refusal.
 */
function sentContent(request: HttpSigSentRequest): Uint8Array {
    if (request.body === undefined) {
        throw new Error(
            'request.body must be the request content as sent (empty bytes or null for none); a response cannot be bound to a request whose content is not known.'
        );
    }
    return bodyBytes(request.body);
}

/**
 * The response minimum covered set (profile §3). A response's body is its
 * content: its Content-Length is no evidence, since a HEAD or 304 response
 * announces a length it does not send. "The request had a body" is likewise
 * the request's content, never its headers: the client holds the whole
 * request by the time it verifies the response.
 */
function responseMinimum(
    body: Uint8Array | string | null | undefined,
    request: HttpSigSentRequest
): string[] {
    const required = [...RESPONSE_MINIMUM];
    if (bodyBytes(body).length > 0) required.push(`"${CONTENT_DIGEST}"`);
    if (sentContent(request).length > 0) required.push(REQUEST_DIGEST);
    return required;
}

/** Refuse as unsupported-algorithm an `alg` other than ed25519, or a key that is not Ed25519 (profile §7). */
function checkAlgorithm(verfer: Verfer, params: Parameters): void {
    const alg = params.get('alg');
    if (alg !== undefined && alg !== ED25519) {
        refuse(
            'unsupported-algorithm',
            `alg "${String(alg)}" is not supported; only ${ED25519}.`
        );
    }
    if (!ED25519_KEY_CODES.has(verfer.code)) {
        refuse(
            'unsupported-algorithm',
            `The key's code ${verfer.code} is not Ed25519.`
        );
    }
}

/**
 * Resolve a `keyid` to a key under profile §7, R1, running §9's steps 13 to
 * 17 in order. The derivation code decides: a non-transferable Ed25519
 * prefix (`B`) is the key itself, and no resolver is asked about it; every
 * transferable code, including a basic `D` prefix, goes through `resolver`
 * to the current key state, and is never decoded as a key.
 *
 * Refuses `malformed-key` for anything that is not a well-formed AID under
 * keripy's `PreDex` codes, or a `B` keyid whose key is not a point of the
 * prime-order subgroup; then `unknown-key` when `expected` is given and
 * differs, or for a transferable AID the resolver does not know; the
 * resolver's own refusal, such as `unsupported-signer`; `malformed-key` for
 * a resolved Ed25519 key outside the prime-order subgroup; and
 * `unsupported-algorithm` for a non-transferable prefix other than `B`.
 *
 * @param expected The AID that must have signed, if one must. Any other keyid
 *     is unknown-key, and its key state is never consulted.
 */
export async function resolveKeyid(
    keyid: string,
    resolver?: HttpSigKeyResolver,
    expected?: string
): Promise<Verfer> {
    const prefix = parsePrefix(keyid);
    if (prefix === null) {
        refuse(
            'malformed-key',
            `keyid "${keyid}" is not a well-formed AID under keripy's PreDex codes.`
        );
    }
    if (prefix.code === MtrDex.Ed25519N && !primeOrderKey(prefix.raw)) {
        refuse(
            'malformed-key',
            `keyid "${keyid}" carries a key outside Ed25519's prime-order subgroup, which no seed yields.`
        );
    }
    if (expected !== undefined && keyid !== expected) {
        refuse(
            'unknown-key',
            `Signed by ${keyid}, not by the expected ${expected}.`
        );
    }
    if (NON_TRANSFERABLE.has(prefix.code)) {
        if (prefix.code !== MtrDex.Ed25519N) {
            refuse(
                'unsupported-algorithm',
                `Non-transferable prefix code ${prefix.code} is not Ed25519.`
            );
        }
        return new Verfer({ qb64: keyid });
    }
    const verfer = resolver === undefined ? null : await resolver(keyid);
    if (verfer === null || verfer === undefined) {
        refuse(
            'unknown-key',
            `No key state is known for the transferable AID ${keyid}.`
        );
    }
    if (ED25519_KEY_CODES.has(verfer.code) && !primeOrderKey(verfer.raw)) {
        refuse(
            'malformed-key',
            `The key resolved for ${keyid} is outside Ed25519's prime-order subgroup, which no seed yields.`
        );
    }
    return verfer;
}

/**
 * The indices of the current signing keys that each satisfy the signing
 * threshold on their own, in key-state order. A threshold that cannot be read
 * is refused as `unsupported-signer`.
 */
export function sufficientKeyIndices(
    keys: readonly string[],
    threshold: KeyState['kt']
): number[] {
    let tholder: Tholder;
    try {
        tholder = new Tholder({ sith: threshold });
    } catch (e) {
        refuse(
            'unsupported-signer',
            `Signing threshold ${JSON.stringify(threshold)} is not usable: ${(e as Error).message}`
        );
    }
    return keys
        .map((_, index) => index)
        .filter((index) => tholder.satisfy([index]));
}

/**
 * The index of a key state's single effective signer (profile §7, R4), which
 * canonical mode requires: the one current signing key that satisfies the
 * signing threshold on its own. A plain single-key state qualifies, and so
 * does a Signify controller after its passcode is rotated (keys
 * `[new, prior-next]`, threshold `['1','0']`), where only the first key does.
 * Any other state, such as a 2-of-3 group or `1` over two keys, is refused as
 * `unsupported-signer`.
 */
export function effectiveKeyIndex(
    keys: readonly string[],
    threshold: KeyState['kt']
): number {
    const alone = sufficientKeyIndices(keys, threshold);
    if (alone.length !== 1) {
        refuse(
            'unsupported-signer',
            `Threshold ${JSON.stringify(threshold)} over ${keys.length} keys has ${alone.length === 0 ? 'no' : 'more than one'} key that satisfies it alone; canonical mode needs a single effective signer.`
        );
    }
    return alone[0];
}

/**
 * The signature base of a received message. A failure to build it is
 * refused with its own code when it has one, else as signature-mismatch,
 * since such a message cannot verify.
 */
function buildBase(
    items: Item[],
    params: Parameters,
    request: HttpSigRequest,
    response?: HttpSigResponse
): string {
    try {
        return signatureBase({
            components: items,
            params,
            request,
            response,
        });
    } catch (e) {
        if (e instanceof HttpSigRefusal) throw e;
        if (e instanceof HttpSigError) {
            // Uncoded failures are values that cannot be represented in a
            // base (a newline, non-ASCII), so the message cannot verify.
            refuse(
                (e.code as HttpSigCode | undefined) ?? 'signature-mismatch',
                e.message
            );
        }
        throw e;
    }
}

/**
 * Refuse a `created` outside the window as signature-stale, and a passed
 * `expires` as signature-expired (profile §6). `hint` is appended to either
 * message.
 */
function checkFreshness(
    params: Parameters,
    policy: HttpSigPolicy,
    now: HttpSigClock | undefined,
    hint: string
): void {
    const t = nowSeconds(now);
    const maxAge = policy.maxAge ?? DEFAULT_MAX_AGE;
    const skew = policy.skew ?? DEFAULT_SKEW;
    const created = params.get('created') as number;
    if (created < t - maxAge - skew || created > t + skew) {
        refuse(
            'signature-stale',
            `created ${created} is outside [${t - maxAge - skew}, ${t + skew}] at ${t}.${hint}`
        );
    }
    const expires = params.get('expires') as number | undefined;
    if (expires !== undefined && expires < t - skew) {
        refuse(
            'signature-expired',
            `expires ${expires} is before ${t - skew} at ${t}.${hint}`
        );
    }
}

/**
 * A message's covered Content-Digest, parsed: missing-component when it is
 * absent, malformed-digest when it cannot be read.
 */
function parseDigest(
    headers: Headers,
    subject = 'Content-Digest'
): Map<string, Uint8Array> {
    const header = headers.get(CONTENT_DIGEST);
    if (header === null) {
        refuse('missing-component', `${subject} is covered and absent.`);
    }
    try {
        return parseContentDigest(header);
    } catch (e) {
        refuse('malformed-digest', `${subject}: ${(e as Error).message}`);
    }
}

/** Refuse as digest-mismatch content that does not match its digest. */
function compareDigest(
    digests: Map<string, Uint8Array>,
    body: Uint8Array | string | null | undefined,
    subject = 'The content'
): void {
    if (!matchContentDigest(digests, bodyBytes(body))) {
        refuse('digest-mismatch', `${subject} does not match its digest.`);
    }
}

function covers(verified: HttpSigVerified, component: string): boolean {
    return verified.components.includes(component);
}

/**
 * §9 steps 10 to 21 for a canonical response: the covered list, the key,
 * the algorithm, the signature base, the signature itself, and freshness.
 */
async function verifyResponseSignature(
    parsed: CanonicalSignature,
    required: string[],
    request: HttpSigRequest,
    response: HttpSigResponse,
    resolver: HttpSigKeyResolver | undefined,
    expected: string,
    policy: HttpSigPolicy,
    now: HttpSigClock | undefined
): Promise<HttpSigVerified> {
    const { label, items, params, signature } = parsed;
    checkComponents(items, 'response');
    checkCoverage(items, required);

    const keyid = params.get('keyid') as string;
    const verfer = await resolveKeyid(keyid, resolver, expected);
    checkAlgorithm(verfer, params);

    const base = buildBase(items, params, request, response);
    if (!verfer.verify(signature, b(base))) {
        refuse('signature-mismatch', `The signature by ${keyid} is invalid.`);
    }
    checkFreshness(
        params,
        policy,
        now,
        ' A client whose clock is wrong refuses every response; check the local clock.'
    );
    return {
        keyid,
        label,
        params,
        components: items.map(serializeItem),
        verfer,
        base,
    };
}

/** The path of a URL, for naming the request in a refusal message. */
function pathOf(url: string): string {
    return new URL(
        url,
        isAbsoluteUrl(url) ? undefined : 'http://relative.invalid'
    ).pathname;
}

/**
 * Verify a response under the profile, as a client that sent `request` in
 * canonical mode.
 *
 * An unsigned 401 is refused as `unauthenticated`, before any other check,
 * and any other unsigned response as `missing-signature`. A `Signature`
 * header that is present but empty is unsigned (profile §8, §9). A legacy
 * response is `mode-mismatch`, with no fallback (profile §8). A canonical
 * response must be signed by `keyid`, cover the response minimum set, be
 * fresh, and match its digest. When it covers `"content-digest";req`, the
 * request's `Content-Digest` is recomputed over `request.body`, which must be
 * the content the client sent. Every covered digest is parsed before any is
 * compared (§9 steps 22 to 24).
 */
export async function verifyResponse(
    args: HttpSigVerifyResponseArgs
): Promise<HttpSigVerified> {
    const sent = sentContent(args.request);
    const headers = toHeaders(args.headers);
    const policy = args.policy ?? {};
    checkPolicy(policy);
    checkClock(args.now);
    const signature = headers.get(SIGNATURE);
    // An empty Signature is no signature on a response (profile §8), so a
    // 401 carrying one is the same unsigned 401.
    if (signature === null || signature === '') {
        if (args.status === 401) {
            refuse(
                'unauthenticated',
                `HTTP ${args.request.method} ${pathOf(args.request.url)} - 401 Unauthorized; the response is unsigned and its body is not trusted.`
            );
        }
        refuse('missing-signature', 'The response is not signed.');
    }
    const input = headers.get(SIGNATURE_INPUT);
    if (input === null) {
        refuse('missing-signature-input', 'Signature-Input is absent.');
    }
    if (detectMode(signature) === 'legacy') {
        refuse(
            'mode-mismatch',
            'A legacy response answered a canonical request.'
        );
    }
    const parsed = parseCanonical(signature, input);
    const verified = await verifyResponseSignature(
        parsed,
        responseMinimum(args.body, args.request),
        {
            method: args.request.method,
            url: args.request.url,
            headers: args.request.headers,
        },
        { status: args.status, headers },
        args.resolver,
        args.keyid,
        policy,
        args.now
    );
    // The body stage: parse both covered digests before comparing either.
    const digests = covers(verified, `"${CONTENT_DIGEST}"`)
        ? parseDigest(headers)
        : undefined;
    const requestDigests = covers(verified, REQUEST_DIGEST)
        ? parseDigest(
              toHeaders(args.request.headers),
              "The request's Content-Digest"
          )
        : undefined;
    if (requestDigests !== undefined) {
        compareDigest(requestDigests, sent, 'The request content');
    }
    if (digests !== undefined) compareDigest(digests, args.body);
    return verified;
}

/**
 * Sign a request in canonical mode. Returns the fields to add to the
 * request: `Content-Digest` when a body is covered, `Signature-Input` and
 * `Signature`. `Signify-Resource` and `Signify-Timestamp` are not used.
 *
 * The default covered set is `@method @authority @path @query`, plus
 * `content-digest` when the body is non-empty. Refuses `uncovered-body` for
 * a non-empty body without `content-digest`, `insufficient-coverage` when
 * the profile's request minimum set is not covered, and
 * `unsupported-algorithm` for an `alg` or a signer that is not Ed25519.
 */
export function signRequest(args: HttpSigSignRequestArgs): HttpSigSignedFields {
    const headers = new Headers(toHeaders(args.headers));
    const body = bodyBytes(args.body);
    const components =
        args.components ??
        (body.length > 0
            ? [...HTTPSIG_REQUEST_DEFAULT, CONTENT_DIGEST]
            : [...HTTPSIG_REQUEST_DEFAULT]);
    const items = components.map(normalizeOrRefuse);
    checkComponents(items, 'request');
    const covered = identities(items);
    const digestId = componentIdentity(normalizeComponent(CONTENT_DIGEST));
    if (body.length > 0 && !covered.has(digestId)) {
        refuse(
            'uncovered-body',
            'A non-empty body must be covered by content-digest.'
        );
    }
    checkCoverage(items, HTTPSIG_REQUEST_MINIMUM);

    const alg = args.alg === undefined ? ED25519 : args.alg;
    if (alg !== null && alg !== ED25519) {
        refuse('unsupported-algorithm', `alg "${alg}" is not supported.`);
    }
    if (args.signer.code !== MtrDex.Ed25519_Seed) {
        refuse('unsupported-algorithm', 'The signer is not Ed25519.');
    }
    const nonce =
        args.nonce === undefined
            ? encodeBase64Url(libsodium.randombytes_buf(16))
            : args.nonce;
    const params = signatureParameters({
        created: args.created ?? Math.floor(Date.now() / 1000),
        expires: args.expires,
        nonce: nonce ?? undefined,
        alg: alg ?? undefined,
        keyid: args.keyid,
        tag: args.tag,
    });

    const fields: Partial<HttpSigSignedFields> = {};
    if (covered.has(digestId)) {
        fields['Content-Digest'] = contentDigest(body);
        headers.set(CONTENT_DIGEST, fields['Content-Digest']);
    }
    const base = buildBase(items, params, {
        method: args.method,
        url: args.url,
        headers,
    });
    const raw = args.signer.sign(b(base)).raw;
    const label = args.label ?? DEFAULT_LABEL;
    fields['Signature-Input'] = serializeDictionary(
        new Map([[label, [items, params]]])
    );
    fields.Signature = serializeDictionary(
        new Map([[label, [new ByteSequence(fromByteArray(raw)), new Map()]]])
    );
    return fields as HttpSigSignedFields;
}
