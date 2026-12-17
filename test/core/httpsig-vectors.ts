/**
 * Loading the shared KERI-profile vectors in test/vectors/keri-rfc9421/,
 * verbatim copies of bakobo/fiki tag keri-profile-v1.2.1 (see the README
 * beside them).
 */
import { readFileSync } from 'node:fs';
import { MtrDex } from '../../src/keri/core/matter.ts';
import { Signer } from '../../src/keri/core/signer.ts';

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

/** The Ed25519 signer for a vector's 32-byte seed, given in hex. */
export function signerFromSeed(seedHex: string): Signer {
    const raw = Uint8Array.from(
        seedHex.match(/../g)!.map((h) => parseInt(h, 16))
    );
    return new Signer({ raw, code: MtrDex.Ed25519_Seed });
}
