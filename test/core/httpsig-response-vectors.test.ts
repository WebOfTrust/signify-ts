/**
 * verifyResponse against the shared vectors: responses.json, and the
 * response cases of refusals.json.
 */
import { assert, beforeAll, describe, expect, it } from 'vitest';
import libsodium from 'libsodium-wrappers-sumo';
import { verifyResponse } from '../../src/keri/core/httpsigning.ts';
import { Verfer } from '../../src/keri/core/verfer.ts';
import { signResponseAs } from './httpsig-agent.ts';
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

const responses = loadVectors('responses');
const refusals = loadVectors('refusals');

/**
 * Response cases signify-ts cannot meet, by id. The client only ever sends
 * canonical requests once it is in canonical mode, so it never holds a
 * legacy request to which a canonical response could answer.
 */
const NOT_A_CLIENT_CASE: Record<string, string> = {
    'canonical-response-to-a-legacy-request':
        'a canonical client never sends a legacy request',
};

beforeAll(async () => {
    await libsodium.ready;
});

describe('the response vectors', () => {
    it('are the copies this implementation follows', () => {
        for (const file of [responses, refusals]) {
            assert.equal(file.keri_vectors_format, VECTORS_FORMAT);
            assert.equal(file.profile.version, PROFILE_VERSION);
        }
    });

    it('reduce each key state to the effective key the table names (R4)', async () => {
        for (const k of responses.keys as Json[]) {
            if (k.kind !== 'transferable') continue;
            const resolve = () => keyTableResolver([k])(k.keyid);
            if (k.effective_key === null) {
                // No single key satisfies the threshold alone.
                expect(await refusalCode(resolve)).toBe('unsupported-signer');
                continue;
            }
            const verfer = (await resolve()) as Verfer;
            assert.equal(
                Buffer.from(verfer.raw).toString('base64url'),
                k.effective_key
            );
        }
    });
});

describe('responses.json', () => {
    const resolver = keyTableResolver(responses.keys);

    it.each(casesOf(responses))('%s verifies', async (_id, c: Json) => {
        const v = await verifyResponse({
            status: c.response.status,
            headers: c.response.headers,
            body: c.response.body,
            request: c.request,
            keyid: c.policy.expected_keyid,
            resolver,
            now: c.now,
        });
        assert.equal(v.keyid, c.expected.keyid);
        assert.deepEqual(v.components, c.expected.covered);
        assert.equal(v.base, c.expected.base);
    });

    it.each(casesOf(responses))(
        '%s is what the test agent signs',
        (_id, c: Json) => {
            // The agent the client tests talk to must sign exactly as the
            // vectors do, or those tests prove nothing about KERIA.
            const input = inputOf(c.response.headers['Signature-Input']);
            const signed = signResponseAs(
                {
                    signer: signerFromSeed(
                        seedFor(responses.keys, input.keyid)
                    ),
                    keyid: input.keyid,
                    created: input.created,
                    nonce: input.nonce ?? undefined,
                },
                { ...c.request, headers: new Headers(c.request.headers) },
                c.response.status,
                c.response.body,
                new Headers(withoutSignature(c.response.headers))
            );
            const sent = c.response.headers;
            assert.equal(
                signed.get('signature-input'),
                sent['Signature-Input']
            );
            assert.equal(signed.get('signature'), sent.Signature);
            assert.equal(
                signed.get('content-digest'),
                sent['Content-Digest'] ?? null
            );
        }
    );
});

describe('refusals.json, response cases', () => {
    const resolver = keyTableResolver(refusals.keys);
    const cases = (refusals.cases as Json[])
        .filter((c) => c.kind === 'response')
        .filter((c) => !(c.id in NOT_A_CLIENT_CASE))
        .map((c): [string, string, Json] => [c.id, c.error, c]);

    it('skips only the cases it names, and each still exists', () => {
        for (const id of Object.keys(NOT_A_CLIENT_CASE)) {
            assert.isTrue(
                refusals.cases.some((c: Json) => c.id === id),
                id
            );
        }
    });

    it.each(cases)('%s is refused as %s', async (_id, error, c: Json) => {
        const outcome = verifyResponse({
            status: c.response.status,
            headers: c.response.headers,
            body: c.response.body,
            request: c.request,
            keyid: c.policy.expected_keyid,
            resolver,
            now: c.now,
        });
        expect(await refusalCode(outcome)).toBe(error);
    });
});
