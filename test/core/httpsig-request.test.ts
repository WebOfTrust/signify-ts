/**
 * signRequest: how a canonical client signs a request (profile §3, §4, §7).
 * The test agent in httpsig-agent.ts judges the result with nothing but the
 * RFC 9421 signature base and the controller's key.
 */
import { assert, beforeAll, describe, expect, it } from 'vitest';
import libsodium from 'libsodium-wrappers-sumo';
import { Item, Parameters, parseDictionary } from 'structured-headers';
import { decodeBase64Url } from '../../src/keri/core/base64.ts';
import {
    HttpSigSignRequestArgs,
    signRequest,
} from '../../src/keri/core/httpsigning.ts';
import { MtrDex } from '../../src/keri/core/matter.ts';
import { Signer } from '../../src/keri/core/signer.ts';
import { checkRequest } from './httpsig-agent.ts';

// A synthetic AID: a well-formed E code, as in the shared vectors.
const CONTROLLER = 'ELLKuZrOw7_eNOyM2TXu5j2YHnEyHnpM1iTUKf4Dxgtx';
const NOW = 1700000030;
const TARGET_URL = 'https://keria.example.com/identifiers?type=rot';
const BODY = '{"name": "alice"}';

let controller: Signer;

/** signRequest for a POST of BODY by the controller, with overrides. */
function sign(overrides: Partial<HttpSigSignRequestArgs> = {}) {
    return signRequest({
        method: 'POST',
        url: TARGET_URL,
        body: BODY,
        signer: controller,
        keyid: CONTROLLER,
        created: NOW,
        ...overrides,
    });
}

/** The covered names and parameters of a Signature-Input field. */
function inputOf(field: string): { names: string[]; params: Parameters } {
    const [member] = Array.from(parseDictionary(field).values());
    const [items, params] = member as [Item[], Parameters];
    return { names: items.map(([name]) => String(name)), params };
}

beforeAll(async () => {
    await libsodium.ready;
    const raw = Uint8Array.from({ length: 32 }, (_, i) => (i + 2) % 256);
    controller = new Signer({ raw, code: MtrDex.Ed25519_Seed });
});

describe('signRequest by default', () => {
    it('covers @method @authority @path @query, and content-digest for a body', () => {
        const { names } = inputOf(sign()['Signature-Input']);
        assert.deepEqual(names, [
            '@method',
            '@authority',
            '@path',
            '@query',
            'content-digest',
        ]);
    });

    it('covers no content-digest and adds none when there is no body', () => {
        const fields = sign({ method: 'GET', body: null });
        assert.notProperty(fields, 'Content-Digest');
        assert.notInclude(
            inputOf(fields['Signature-Input']).names,
            'content-digest'
        );
    });

    it('adds the sha-256 Content-Digest of the body', () => {
        assert.match(sign()['Content-Digest']!, /^sha-256=:.+:$/);
    });

    it('emits created, nonce, alg and keyid, in that order', () => {
        const { params } = inputOf(sign()['Signature-Input']);
        assert.deepEqual(Array.from(params.keys()), [
            'created',
            'nonce',
            'alg',
            'keyid',
        ]);
    });

    it('names the algorithm ed25519', () => {
        const { params } = inputOf(sign()['Signature-Input']);
        assert.equal(params.get('alg'), 'ed25519');
    });

    it('names the signer by its AID', () => {
        const { params } = inputOf(sign()['Signature-Input']);
        assert.equal(params.get('keyid'), CONTROLLER);
    });

    it('takes created from the clock', () => {
        const { params } = inputOf(
            sign({ created: undefined })['Signature-Input']
        );
        assert.approximately(
            params.get('created') as number,
            Math.floor(Date.now() / 1000),
            5
        );
    });

    it('draws a nonce of at least 128 bits', () => {
        const nonce = inputOf(sign()['Signature-Input']).params.get('nonce');
        assert.isAtLeast(decodeBase64Url(nonce as string).length, 16);
    });

    it('draws a fresh nonce each time', () => {
        const a = inputOf(sign()['Signature-Input']).params.get('nonce');
        const b = inputOf(sign()['Signature-Input']).params.get('nonce');
        assert.notEqual(a, b);
    });

    it('adds no Signify-Resource or Signify-Timestamp', () => {
        // Those are the legacy scheme's; canonical mode does not use them.
        const fields = sign();
        assert.notProperty(fields, 'Signify-Resource');
        assert.notProperty(fields, 'Signify-Timestamp');
    });
});

describe('signRequest produces what the agent verifies', () => {
    const received = (url: string, fields: Record<string, string>) => ({
        method: 'POST',
        url,
        headers: new Headers(fields),
        body: BODY,
    });

    it('a request the agent verifies under the controller key', () => {
        const fields = { ...sign() };
        expect(() =>
            checkRequest(received(TARGET_URL, fields), controller.verfer)
        ).not.toThrow();
    });

    it('a signature that fails once the path changes', () => {
        const fields = { ...sign() };
        const moved = TARGET_URL.replace('/identifiers', '/identifiers2');
        expect(() =>
            checkRequest(received(moved, fields), controller.verfer)
        ).toThrow(/does not verify/);
    });

    it('a signature over the path exactly as given, unnormalized (profile §2)', () => {
        const url = 'https://x.example/a/%2e%2e/b';
        const fields = { ...sign({ url }) };
        expect(() =>
            checkRequest(received(url, fields), controller.verfer)
        ).not.toThrow();
        // A receiver that normalized the dot segments away would not verify it.
        expect(() =>
            checkRequest(
                received('https://x.example/b', fields),
                controller.verfer
            )
        ).toThrow(/does not verify/);
    });
});

describe('signRequest refuses (profile §9)', () => {
    it('a non-empty body without content-digest as uncovered-body', () => {
        expect(() =>
            sign({ components: ['@method', '@authority', '@path', '@query'] })
        ).toThrow(/^uncovered-body:/);
    });

    it('a covered set below the request minimum as insufficient-coverage', () => {
        // @query is in the minimum and left out.
        expect(() =>
            sign({ components: ['@method', '@path', 'content-digest'] })
        ).toThrow(/^insufficient-coverage:/);
    });

    it('an alg other than ed25519 as unsupported-algorithm', () => {
        expect(() => sign({ alg: 'hmac-sha256' })).toThrow(
            /^unsupported-algorithm:/
        );
    });

    it('req on a request component as unsupported-component', () => {
        // req names the request from inside a response (RFC 9421 §2.4).
        expect(() =>
            sign({
                components: [
                    '@method',
                    '"@path";req',
                    '@query',
                    'content-digest',
                ],
            })
        ).toThrow(/^unsupported-component:/);
    });

    it('a covered field the request lacks as missing-component', () => {
        expect(() =>
            sign({
                components: [
                    '@method',
                    '@path',
                    '@query',
                    'content-digest',
                    'x-absent',
                ],
            })
        ).toThrow(/^missing-component:/);
    });
});
