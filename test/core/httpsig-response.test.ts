/**
 * verifyResponse: how a canonical client judges the response to a request it
 * sent (profile §8, §9). The responses come from the test agent in
 * httpsig-agent.ts, which signs with nothing but the RFC 9421 signature base.
 */
import { assert, beforeAll, describe, expect, it } from 'vitest';
import libsodium from 'libsodium-wrappers-sumo';
import { contentDigest } from '../../src/keri/core/httpsig.ts';
import {
    HttpSigRefusal,
    HttpSigVerifyResponseArgs,
    checkPolicy,
    effectiveKeyIndex,
    resolveKeyid,
    verifyResponse,
} from '../../src/keri/core/httpsigning.ts';
import { SignedHeaderAuthenticator } from '../../src/keri/core/authing.ts';
import { Matter, MtrDex } from '../../src/keri/core/matter.ts';
import { Signer } from '../../src/keri/core/signer.ts';
import { Verfer } from '../../src/keri/core/verfer.ts';
import {
    ReceivedRequest,
    ResponseSigning,
    signResponseAs,
} from './httpsig-agent.ts';

// Synthetic AIDs: well-formed E codes, as in the shared vectors.
const CONTROLLER = 'ELLKuZrOw7_eNOyM2TXu5j2YHnEyHnpM1iTUKf4Dxgtx';
const AGENT = 'EIhwv8kMnCY92GevqHtBlMT8cQD96m3XkNav--Ti-4Q6';
const NOW = 1700000030;
const TARGET_URL = 'https://keria.example.com/identifiers?type=rot';
const BODY = '{"name": "alice"}';
const REPLY = '{"done": true}';

let controller: Signer;
let agent: Signer;

function seed(n: number): Uint8Array {
    return Uint8Array.from({ length: 32 }, (_, i) => (i + n) % 256);
}

function resolver(keyid: string): Verfer | null {
    if (keyid === CONTROLLER) return controller.verfer;
    if (keyid === AGENT) return agent.verfer;
    return null;
}

/**
 * A POST as the client sent it. It is unsigned: a response binds the
 * request's method, path, query and Content-Digest, not its signature.
 */
function sentPost(): ReceivedRequest {
    const headers = new Headers({ 'Content-Digest': contentDigest(BODY) });
    return { method: 'POST', url: TARGET_URL, headers, body: BODY };
}

/** A GET as the client sent it, with no content. */
function sentGet(): ReceivedRequest {
    return {
        method: 'GET',
        url: TARGET_URL,
        headers: new Headers(),
        body: null,
    };
}

/** The agent's signed 200 reply to a request. */
function reply(
    request: ReceivedRequest,
    signing: Partial<ResponseSigning> = {}
): Headers {
    return signResponseAs(
        { signer: agent, keyid: AGENT, created: NOW, ...signing },
        request,
        200,
        REPLY
    );
}

/** verifyResponse on the agent's reply to `request`, with overrides. */
function verify(
    request: ReceivedRequest,
    overrides: Partial<HttpSigVerifyResponseArgs> = {}
) {
    return verifyResponse({
        status: 200,
        headers: reply(request),
        body: REPLY,
        request,
        keyid: AGENT,
        resolver,
        now: NOW,
        ...overrides,
    });
}

/** The headers of a legacy response, signed as KERIA signs one. */
async function legacyReply(): Promise<Headers> {
    const prepared = await new SignedHeaderAuthenticator(
        agent,
        agent.verfer
    ).prepare(
        new Request(TARGET_URL, {
            headers: new Headers({
                'Signify-Resource': AGENT,
                'Signify-Timestamp': '2026-01-01T00:00:00.000000+00:00',
            }),
        }),
        AGENT,
        AGENT
    );
    return prepared.headers;
}

beforeAll(async () => {
    await libsodium.ready;
    controller = new Signer({ raw: seed(2), code: MtrDex.Ed25519_Seed });
    agent = new Signer({ raw: seed(3), code: MtrDex.Ed25519_Seed });
});

describe('verifyResponse accepts a canonical reply', () => {
    it('signed by the expected agent', async () => {
        const v = await verify(sentPost());
        assert.equal(v.keyid, AGENT);
    });

    it('under the key the resolver gives for that agent', async () => {
        const v = await verify(sentPost());
        assert.equal(v.verfer.qb64, agent.verfer.qb64);
    });

    it('covering the status, the request it answers, and both bodies', async () => {
        const v = await verify(sentPost());
        assert.deepEqual(v.components, [
            '"@status"',
            '"@method";req',
            '"@path";req',
            '"@query";req',
            '"content-digest"', // the reply has a body
            '"content-digest";req', // the request had one too
        ]);
    });

    it('without "content-digest";req when the request had no content', async () => {
        const v = await verify(sentGet());
        assert.notInclude(v.components, '"content-digest";req');
    });

    it('reading the reply Content-Digest twice: once for the base, once to check it', async () => {
        let reads = 0;
        class Counting extends Headers {
            get(name: string) {
                if (name.toLowerCase() === 'content-digest') reads++;
                return super.get(name);
            }
        }
        const request = sentPost();
        await verify(request, { headers: new Counting(reply(request)) });
        expect(reads).toBe(2);
    });
});

describe('verifyResponse refuses an unsigned or legacy reply (profile §8)', () => {
    const unsigned = (status: number, headers: Record<string, string>) =>
        verifyResponse({
            status,
            headers,
            body: 'nope',
            request: sentGet(),
            keyid: AGENT,
            resolver,
        });

    it('reports an unsigned 401 as unauthenticated', async () => {
        await expect(unsigned(401, {})).rejects.toThrow(/^unauthenticated:/);
    });

    it('reports any other unsigned reply as missing-signature', async () => {
        await expect(unsigned(500, {})).rejects.toThrow(/^missing-signature:/);
    });

    it('treats an empty Signature on a 401 as unsigned', async () => {
        await expect(unsigned(401, { Signature: '' })).rejects.toThrow(
            /^unauthenticated:/
        );
    });

    it('treats an empty Signature on any other status as unsigned', async () => {
        await expect(unsigned(500, { Signature: '' })).rejects.toThrow(
            /^missing-signature:/
        );
    });

    it('refuses a legacy reply as mode-mismatch, with no fallback', async () => {
        const request = sentGet();
        const headers = await legacyReply();
        await expect(verify(request, { headers, body: '' })).rejects.toThrow(
            /^mode-mismatch:/
        );
    });
});

describe('verifyResponse requires the response minimum (profile §3)', () => {
    const MINIMUM = ['@status', '"@method";req', '"@path";req', '"@query";req'];

    it('refuses a reply that leaves "content-digest";req out after a request with content', async () => {
        const request = sentPost();
        const headers = reply(request, {
            components: [...MINIMUM, 'content-digest'],
        });
        await expect(verify(request, { headers })).rejects.toThrow(
            /^insufficient-coverage:/
        );
    });

    it('refuses a reply with a body that leaves its own content-digest out', async () => {
        const request = sentGet();
        const headers = reply(request, { components: MINIMUM });
        await expect(verify(request, { headers })).rejects.toThrow(
            /^insufficient-coverage:/
        );
    });

    it('reads the request content, not headers that announce some', async () => {
        // The header-time request rule would count these as a body; the
        // response minimum must not.
        const request: ReceivedRequest = {
            method: 'POST',
            url: TARGET_URL,
            headers: new Headers({
                'Transfer-Encoding': 'chunked',
                'Content-Length': '5',
            }),
            body: new Uint8Array(),
        };
        const v = await verify(request);
        assert.notInclude(v.components, '"content-digest";req');
    });
});

describe('verifyResponse binds the reply to the content the client sent', () => {
    it('refuses, as a caller error, a request whose content is not known', async () => {
        const request = { ...sentPost(), body: undefined };
        const outcome = verify(sentPost(), { request });
        await expect(outcome).rejects.toThrow(
            /request\.body must be the request content/
        );
        await expect(outcome).rejects.not.toBeInstanceOf(HttpSigRefusal);
    });

    it('refuses an unknown request content before even an unsigned 401', async () => {
        const outcome = verifyResponse({
            status: 401,
            headers: {},
            body: null,
            request: { ...sentPost(), body: undefined },
            keyid: AGENT,
            resolver,
        });
        await expect(outcome).rejects.toThrow(
            /request\.body must be the request content/
        );
    });

    it('recomputes the request digest over the content the client kept', async () => {
        const request = sentPost();
        const misbooked = { ...request, body: '{"name": "mallory"}' };
        await expect(
            verify(request, { headers: reply(request), request: misbooked })
        ).rejects.toThrow(/^digest-mismatch: The request content/);
    });

    it('refuses a replaced reply body as digest-mismatch', async () => {
        await expect(
            verify(sentPost(), { body: '{"done": 0}' })
        ).rejects.toThrow(/^digest-mismatch: The content/);
    });

    it('refuses a malformed request Content-Digest as malformed-digest', async () => {
        const request = sentPost();
        request.headers.set('Content-Digest', 'sha-256=?1');
        await expect(verify(request)).rejects.toThrow(/^malformed-digest:/);
    });

    it('parses both digests before comparing either (§9 steps 22 to 24)', async () => {
        // The replaced reply body would be digest-mismatch, but the
        // malformed request digest is found first.
        const request = sentPost();
        request.headers.set('Content-Digest', 'sha-256=?1');
        await expect(verify(request, { body: '{"done": 0}' })).rejects.toThrow(
            /^malformed-digest:/
        );
    });
});

describe('verifyResponse checks the signer is the expected agent (profile §9)', () => {
    it('refuses a reply signed by another AID as unknown-key', async () => {
        const request = sentPost();
        const headers = reply(request, {
            signer: controller,
            keyid: CONTROLLER,
        });
        await expect(verify(request, { headers })).rejects.toThrow(
            /^unknown-key: Signed by/
        );
    });

    it('reports a malformed keyid as malformed-key, ahead of the expected-AID check', async () => {
        const request = sentPost();
        const headers = reply(request, { keyid: 'not-an-aid' });
        await expect(verify(request, { headers })).rejects.toThrow(
            /^malformed-key:/
        );
    });

    it('never consults the key state of an unexpected AID', async () => {
        const asked: string[] = [];
        const recording = (keyid: string) => {
            asked.push(keyid);
            return resolver(keyid);
        };
        const request = sentPost();
        const headers = reply(request, {
            signer: controller,
            keyid: CONTROLLER,
        });
        await verify(request, { headers, resolver: recording }).catch(() => {});
        assert.deepEqual(asked, []);
    });
});

describe('verifyResponse checks freshness (profile §6)', () => {
    it('refuses a stale reply and suggests checking the local clock', async () => {
        await expect(verify(sentPost(), { now: NOW + 10000 })).rejects.toThrow(
            /^signature-stale:.*check the local clock/
        );
    });

    it('accepts an older reply when the policy widens maxAge', async () => {
        const v = verify(sentPost(), {
            now: NOW + 3600,
            policy: { maxAge: 3600 },
        });
        await expect(v).resolves.toBeDefined();
    });

    it('reads the clock through a function', async () => {
        await expect(
            verify(sentPost(), { now: () => NOW + 3600 })
        ).rejects.toThrow(/^signature-stale:/);
    });

    it('rounds a fractional clock down to whole seconds', async () => {
        // Default maxAge 300 plus skew 60: created NOW is fresh until NOW + 360.
        await expect(
            verify(sentPost(), { now: NOW + 360.9 })
        ).resolves.toBeDefined();
        await expect(verify(sentPost(), { now: NOW + 361 })).rejects.toThrow(
            /^signature-stale:/
        );
    });

    it('refuses, as a caller error, a clock that is not a finite number', async () => {
        for (const now of [NaN, Infinity, -Infinity, '1700000030']) {
            await expect(
                verify(sentPost(), { now: now as number })
            ).rejects.toThrow(/finite number/);
        }
    });

    it('refuses, as a caller error, a clock function that returns NaN', async () => {
        await expect(verify(sentPost(), { now: () => NaN })).rejects.toThrow(
            /finite number/
        );
    });
});

describe('checkPolicy (profile §6)', () => {
    it('accepts an empty policy', () => {
        expect(() => checkPolicy({})).not.toThrow();
    });

    it('refuses a maxAge of zero', () => {
        expect(() => checkPolicy({ maxAge: 0 })).toThrow(/positive integer/);
    });

    it('refuses a negative skew', () => {
        expect(() => checkPolicy({ skew: -1 })).toThrow(/positive integer/);
    });

    it('refuses a fractional maxAge', () => {
        expect(() => checkPolicy({ maxAge: 1.5 })).toThrow(/positive integer/);
    });

    it('is applied by verifyResponse before the reply is read', async () => {
        await expect(
            verifyResponse({
                status: 200,
                headers: {},
                body: null,
                request: sentGet(),
                keyid: AGENT,
                policy: { skew: 0 },
            })
        ).rejects.toThrow(/positive integer/);
    });
});

describe('resolveKeyid (profile §7, R1)', () => {
    const SMALL_B = 'BAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'; // the identity point
    // The controller's key plus a point of order 8, from the vectors' weak_key.
    const MIXED = 'DE_UoJ5rOdBFciLjTX96aNC50vLaB83stZdYselOv9HD';

    it('derives a non-transferable Ed25519 key from the prefix alone', async () => {
        const nt = new Signer({
            raw: seed(0),
            code: MtrDex.Ed25519_Seed,
            transferable: false,
        });
        assert.equal((await resolveKeyid(nt.verfer.qb64)).qb64, nt.verfer.qb64);
    });

    it('never asks a resolver about a B keyid', async () => {
        const nt = new Signer({
            raw: seed(9),
            code: MtrDex.Ed25519_Seed,
            transferable: false,
        });
        const never = () => {
            throw new Error('the resolver was asked about a B keyid');
        };
        await expect(
            resolveKeyid(nt.verfer.qb64, never)
        ).resolves.toBeDefined();
    });

    it('refuses a B keyid whose key has small order as malformed-key', async () => {
        // A signature verifies under the identity point over any message.
        await expect(resolveKeyid(SMALL_B)).rejects.toThrow(/^malformed-key:/);
    });

    it('refuses the same small-order key with its sign bit set', async () => {
        const raw = new Uint8Array(32);
        raw[0] = 1;
        raw[31] = 0x80;
        const keyid = new Matter({ raw, code: MtrDex.Ed25519N }).qb64;
        await expect(resolveKeyid(keyid)).rejects.toThrow(/^malformed-key:/);
    });

    it('refuses a small-order B keyid before comparing the expected keyid', async () => {
        await expect(resolveKeyid(SMALL_B, resolver, AGENT)).rejects.toThrow(
            /^malformed-key:/
        );
    });

    it('refuses a resolved key outside the prime-order subgroup as malformed-key', async () => {
        const weak = () => new Verfer({ qb64: MIXED });
        await expect(resolveKeyid(CONTROLLER, weak)).rejects.toThrow(
            /^malformed-key:/
        );
    });

    it('never decodes a transferable D keyid as a key', async () => {
        // D is a key code, not an AID a KEL is held for.
        await expect(resolveKeyid(controller.verfer.qb64)).rejects.toThrow(
            /^unknown-key:/
        );
    });

    it('refuses an AID with trailing characters as malformed-key', async () => {
        await expect(resolveKeyid(CONTROLLER + 'A', resolver)).rejects.toThrow(
            /^malformed-key:/
        );
    });

    it('refuses a non-transferable prefix of another algorithm as unsupported-algorithm', async () => {
        const k1 = new Matter({ raw: new Uint8Array(33), code: '1AAA' }).qb64;
        await expect(resolveKeyid(k1)).rejects.toThrow(
            /^unsupported-algorithm:/
        );
    });

    it('reports such a prefix as unknown-key when another AID is expected', async () => {
        const k1 = '1AAAAgABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f';
        await expect(resolveKeyid(k1, resolver, AGENT)).rejects.toThrow(
            /^unknown-key:/
        );
    });

    it('recognizes an Ed448 prefix as an AID', async () => {
        const ed448 =
            '1AADAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4';
        // unknown-key, not malformed-key: well formed, but no KEL is held.
        await expect(resolveKeyid(ed448, () => null)).rejects.toThrow(
            /^unknown-key:/
        );
    });

    it('recognizes a 1AAE prefix as an AID', async () => {
        const sig448 = '1AAE' + 'A'.repeat(152);
        await expect(resolveKeyid(sig448, () => null)).rejects.toThrow(
            /^unknown-key:/
        );
    });

    it('refuses a code outside keripy PreDex as malformed-key', async () => {
        await expect(resolveKeyid('1AAF' + 'A'.repeat(4))).rejects.toThrow(
            /^malformed-key:/
        );
    });

    it('reports an AID the resolver holds no KEL for as unknown-key', async () => {
        await expect(resolveKeyid(CONTROLLER, () => undefined)).rejects.toThrow(
            /^unknown-key:/
        );
    });
});

describe('effectiveKeyIndex (profile R4)', () => {
    const PAIR = ['a', 'b'];

    it('names the only key of a single-key state', () => {
        assert.equal(effectiveKeyIndex(['a'], '1'), 0);
    });

    it('names the only key under a weighted threshold of one', () => {
        assert.equal(effectiveKeyIndex(['a'], ['1']), 0);
    });

    it('names the first key of a Signify controller after a passcode rotation', () => {
        // keys [new, prior-next], threshold ['1', '0']
        assert.equal(effectiveKeyIndex(PAIR, ['1', '0']), 0);
    });

    it('names the second key when only it carries weight', () => {
        assert.equal(effectiveKeyIndex(PAIR, ['0', '1']), 1);
    });

    it('refuses threshold 1 over two keys as unsupported-signer', () => {
        // Either key alone satisfies it, so neither is the effective signer.
        expect(() => effectiveKeyIndex(PAIR, '1')).toThrow(
            /^unsupported-signer:/
        );
    });

    it('refuses a 2-of-3 group as unsupported-signer', () => {
        expect(() => effectiveKeyIndex(['a', 'b', 'c'], '2')).toThrow(
            /^unsupported-signer:/
        );
    });

    it('refuses weights that no single key meets as unsupported-signer', () => {
        expect(() => effectiveKeyIndex(PAIR, ['1/2', '1/2'])).toThrow(
            /^unsupported-signer:/
        );
    });

    it('surfaces through verifyResponse when the resolver uses it', async () => {
        const keys = [agent.verfer.qb64, controller.verfer.qb64];
        const fromKeyState = () =>
            new Verfer({ qb64: keys[effectiveKeyIndex(keys, '1')] });
        await expect(
            verify(sentPost(), { resolver: fromKeyState })
        ).rejects.toThrow(/^unsupported-signer:/);
    });
});

describe('HttpSigRefusal', () => {
    it('is an Error carrying its code', async () => {
        const e = await verify(sentPost(), { headers: {} }).catch((e) => e);
        assert.instanceOf(e, Error);
        assert.instanceOf(e, HttpSigRefusal);
        assert.equal((e as HttpSigRefusal).code, 'missing-signature');
    });
});

describe('verifyResponse keeps peer input inside the refusal codes (profile §9)', () => {
    it('reads headers from a polyfill or another realm, not only a Headers', async () => {
        const request = sentPost();
        const fields = reply(request);
        const foreign = {
            get: (name: string) => fields.get(name),
            has: (name: string) => fields.has(name),
            forEach: (fn: (value: string, name: string) => void) =>
                fields.forEach((v, k) => fn(v, k)),
        };
        assert.isFalse((foreign as unknown) instanceof Headers);
        const v = await verify(request, {
            headers: foreign as unknown as Headers,
        });
        assert.equal(v.keyid, AGENT);
    });

    it('reads a Decimal only where it is a signature parameter (§4)', async () => {
        // "created=1.0" inside the nonce String is not a parameter.
        const request = sentPost();
        const headers = reply(request, { nonce: 'x;created=1.0' });
        await expect(verify(request, { headers })).resolves.toBeDefined();
    });

    it('refuses a Decimal created as malformed-signature-input', async () => {
        const request = sentPost();
        const headers = reply(request);
        headers.set(
            'Signature-Input',
            headers
                .get('Signature-Input')!
                .replace(`created=${NOW}`, `created=${NOW}.0`)
        );
        await expect(verify(request, { headers })).rejects.toThrow(
            /^malformed-signature-input:/
        );
    });

    it('refuses a covered name that is not a field name as missing-component', async () => {
        const request = sentPost();
        const headers = reply(request);
        headers.set(
            'Signature-Input',
            headers
                .get('Signature-Input')!
                .replace(
                    '"content-digest";req)',
                    '"content-digest";req "bad name")'
                )
        );
        await expect(verify(request, { headers })).rejects.toThrow(
            /^missing-component:/
        );
    });
});
