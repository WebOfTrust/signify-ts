/**
 * Loading the shared KERI-profile vectors in test/vectors/keri-rfc9421/,
 * verbatim copies of bakobo/fiki tag keri-profile-v1.2.1 (see the README
 * beside them).
 */
import { readFileSync } from 'node:fs';
import {
    Item,
    Parameters,
    parseDictionary,
    serializeItem,
} from 'structured-headers';
import {
    HttpSigKeyResolver,
    HttpSigRefusal,
    effectiveKeyIndex,
} from '../../src/keri/core/httpsigning.ts';
import { MtrDex } from '../../src/keri/core/matter.ts';
import { Signer } from '../../src/keri/core/signer.ts';
import { Verfer } from '../../src/keri/core/verfer.ts';

/* eslint-disable @typescript-eslint/no-explicit-any */
/** A vector file or case: JSON whose shape the file's own header describes. */
export type Json = any;

/** The vectors format and profile version these copies are. */
export const VECTORS_FORMAT = 9;
export const PROFILE_VERSION = '1.2.1';
export const PROFILE_WHERE =
    'https://github.com/bakobo/fiki/blob/keri-profile-v1.2.1/docs/keri-profile.md';

export function loadVectors(name: string): Json {
    return JSON.parse(
        readFileSync(
            new URL(`../vectors/keri-rfc9421/${name}.json`, import.meta.url),
            'utf8'
        )
    );
}

/** A file's cases as [id, case] pairs, so it.each names each test by id. */
export function casesOf(file: Json): [string, Json][] {
    return file.cases.map((c: Json): [string, Json] => [c.id, c]);
}

/** The Ed25519 signer for a vector's 32-byte seed, given in hex. */
export function signerFromSeed(seedHex: string): Signer {
    const raw = Uint8Array.from(
        seedHex.match(/../g)!.map((h) => parseInt(h, 16))
    );
    return new Signer({ raw, code: MtrDex.Ed25519_Seed });
}

/**
 * The keys table stands in for the KEL a client holds (vector header). Each
 * transferable entry's key state is reduced to its single effective signer
 * with effectiveKeyIndex (profile R4), so the table's effective_key is
 * checked rather than trusted, and a state without one is refused as
 * unsupported-signer. A non-transferable keyid never reaches a resolver.
 */
export function keyTableResolver(keys: Json[]): HttpSigKeyResolver {
    const states = new Map<string, Json>();
    for (const k of keys) {
        if (k.kind === 'transferable') states.set(k.keyid, k.key_state);
    }
    return (keyid) => {
        const state = states.get(keyid);
        if (state === undefined) return null;
        const index = effectiveKeyIndex(state.keys, state.threshold);
        return new Verfer({ qb64: state.keys[index] });
    };
}

/** The seed of the key a keyid signs with, from a file's keys table. */
export function seedFor(keys: Json[], keyid: string): string {
    return keys.find((k: Json) => k.keyid === keyid).seed_hex;
}

/** A Signature-Input field parsed into the arguments a signer takes. */
export function inputOf(signatureInput: string) {
    const [[label, member]] = Array.from(parseDictionary(signatureInput));
    const [items, params] = member as [Item[], Parameters];
    return {
        label,
        components: items.map(serializeItem),
        created: params.get('created') as number,
        expires: params.get('expires') as number | undefined,
        nonce: (params.get('nonce') as string | undefined) ?? null,
        alg: (params.get('alg') as string | undefined) ?? null,
        keyid: params.get('keyid') as string,
    };
}

/** A message's headers without the fields a signer adds. */
export function withoutSignature(
    headers: Record<string, string>
): Record<string, string> {
    const added = ['signature', 'signature-input', 'content-digest'];
    return Object.fromEntries(
        Object.entries(headers).filter(
            ([k]) => !added.includes(k.toLowerCase())
        )
    );
}

/** The refusal code an outcome ends in, or 'accepted'. */
export async function refusalCode(
    outcome: Promise<unknown> | (() => unknown)
): Promise<string> {
    try {
        await (typeof outcome === 'function' ? outcome() : outcome);
    } catch (e) {
        if (e instanceof HttpSigRefusal) return e.code;
        throw e;
    }
    return 'accepted';
}
