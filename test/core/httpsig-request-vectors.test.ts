/**
 * signRequest against the shared vectors: requests.json, and the
 * sign-request cases of refusals.json.
 */
import { assert, beforeAll, describe, expect, it } from 'vitest';
import libsodium from 'libsodium-wrappers-sumo';
import {
    HTTPSIG_REFUSAL_CODES,
    signRequest,
} from '../../src/keri/core/httpsigning.ts';
import { Verfer } from '../../src/keri/core/verfer.ts';
import { checkRequest } from './httpsig-agent.ts';
import {
    Json,
    PROFILE_VERSION,
    VECTORS_FORMAT,
    casesOf,
    inputOf,
    keyTableResolver,
    loadVectors,
    refusalCode,
    seedFor,
    signerFromSeed,
    withoutSignature,
} from './httpsig-vectors.ts';

const requests = loadVectors('requests');
const refusals = loadVectors('refusals');

beforeAll(async () => {
    await libsodium.ready;
});

describe('the request vectors', () => {
    it('are the copies this implementation follows', () => {
        assert.equal(requests.keri_vectors_format, VECTORS_FORMAT);
        assert.equal(requests.profile.version, PROFILE_VERSION);
    });

    it('name refusals with exactly the codes this implementation raises', () => {
        assert.deepEqual(refusals.codes, [...HTTPSIG_REFUSAL_CODES]);
    });

    it('carry a refusal case for every code', () => {
        const used = new Set(refusals.cases.map((c: Json) => c.error));
        assert.deepEqual(
            refusals.codes.filter((c: string) => !used.has(c)),
            []
        );
    });
});

describe('requests.json', () => {
    const resolver = keyTableResolver(requests.keys);

    it.each(casesOf(requests))(
        '%s is accepted by the test agent',
        async (_id, c: Json) => {
            // The agent the client tests talk to must accept what the
            // vectors call valid, or those tests prove nothing about KERIA.
            const keyid = inputOf(c.request.headers['Signature-Input']).keyid;
            const verfer = keyid.startsWith('B')
                ? new Verfer({ qb64: keyid })
                : ((await resolver(keyid)) as Verfer);
            const { components } = checkRequest(
                { ...c.request, headers: new Headers(c.request.headers) },
                verfer
            );
            assert.deepEqual(
                components,
                c.expected.covered.map((s: string) => JSON.parse(s))
            );
        }
    );

    // The verify_only cases carry a digest member a sha-256-only signer does
    // not emit, or a byte sequence without the padding a signer emits. A B
    // keyid the keys table does not list has no seed to sign with.
    const signable = casesOf(requests).filter(
        ([id, c]) =>
            !requests.verify_only.includes(id) &&
            requests.keys.some(
                (k: Json) =>
                    k.keyid ===
                    inputOf(c.request.headers['Signature-Input']).keyid
            )
    );

    it.each(signable)('%s is reproduced by signRequest', (_id, c: Json) => {
        const headers = c.request.headers;
        const input = inputOf(headers['Signature-Input']);
        const signed = signRequest({
            method: c.request.method,
            url: c.request.url,
            headers: withoutSignature(headers),
            body: c.request.body,
            signer: signerFromSeed(seedFor(requests.keys, input.keyid)),
            ...input,
        });
        assert.equal(signed['Signature-Input'], headers['Signature-Input']);
        assert.equal(signed.Signature, headers.Signature);
        assert.equal(signed['Content-Digest'], headers['Content-Digest']);
    });
});

describe('refusals.json, sign-request cases', () => {
    const cases = (refusals.cases as Json[])
        .filter((c) => c.kind === 'sign-request')
        .map((c): [string, string, Json] => [c.id, c.error, c]);

    it.each(cases)('%s is refused as %s', async (_id, error, c: Json) => {
        const outcome = () =>
            signRequest({
                method: c.request.method,
                url: c.request.url,
                headers: c.request.headers,
                body: c.request.body,
                components: c.covered,
                keyid: c.keyid,
                signer: signerFromSeed(c.seed_hex),
            });
        expect(await refusalCode(outcome)).toBe(error);
    });
});
