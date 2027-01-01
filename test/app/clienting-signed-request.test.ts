import {
    afterEach,
    assert,
    beforeAll,
    describe,
    expect,
    test,
    vi,
} from 'vitest';
import { AuthMode } from '../../src/keri/app/clienting.ts';
import { HEADER_SIG_SENDER } from '../../src/keri/core/httping.ts';
import { Verfer } from '../../src/keri/core/verfer.ts';
import { checkRequest } from '../core/httpsig-agent.ts';
import { client, mockKeria, refusalCode, setUpKeys } from './keria-rfc9421.ts';
import { mockGetAID } from './test-utils.ts';

const AID1 = mockGetAID.prefix;

beforeAll(setUpKeys);

afterEach(() => {
    vi.restoreAllMocks();
});

describe('createSignedRequest', () => {
    const init = () => ({
        headers: new Headers({ 'Content-Type': 'application/json' }),
        method: 'POST',
        body: JSON.stringify({ foo: true }),
    });
    const aid1Verfer = () => new Verfer({ qb64: mockGetAID.state.k[0] });

    /** What a third party holding aid1's key makes of the request. */
    async function verifyThirdParty(request: Request, verfer = aid1Verfer()) {
        return checkRequest(
            {
                method: request.method,
                url: request.url,
                headers: request.headers,
                body: new Uint8Array(await request.clone().arrayBuffer()),
            },
            verfer
        );
    }

    test('signs canonically when asked, covering @authority and the body', async () => {
        mockKeria({ mode: 'legacy' });
        const c = await client(AuthMode.SignedHeaders);
        const request = await c.createSignedRequest(
            'aid1',
            'http://example.com/test?x=1',
            init(),
            { authMode: AuthMode.RFC9421 }
        );
        assert.isFalse(request.headers.has(HEADER_SIG_SENDER));
        const v = await verifyThirdParty(request);
        assert.equal(v.params.get('keyid'), AID1);
        assert.deepEqual(v.components, [
            '@method',
            '@authority',
            '@path',
            '@query',
            'content-digest',
        ]);
        assert.include(v.base, '"@authority": example.com\n');
        assert.equal(await request.text(), '{"foo":true}');
    });

    test('signs the target exactly as fetch will send it', async () => {
        // fetch() puts the WHATWG-serialized URL on the wire, dot segments
        // removed and quotes encoded; the signature must cover that form.
        mockKeria({ mode: 'legacy' });
        const c = await client(AuthMode.SignedHeaders);
        const request = await c.createSignedRequest(
            'aid1',
            "http://example.com/a/%2e%2e/test?q='1'",
            init(),
            { authMode: AuthMode.RFC9421 }
        );
        assert.equal(request.url, 'http://example.com/test?q=%271%27');
        const v = await verifyThirdParty(request);
        assert.include(v.base, '"@path": /test\n');
        assert.include(v.base, '"@query": ?q=%271%27\n');
    });

    test('follows the client mode by default', async () => {
        mockKeria({ mode: 'canonical' });
        const c = await client();
        const request = await c.createSignedRequest(
            'aid1',
            'http://example.com/test',
            init()
        );
        assert.isFalse(request.headers.has(HEADER_SIG_SENDER)); // not legacy
        const v = await verifyThirdParty(request);
        assert.equal(v.params.get('keyid'), AID1);
    });

    test('stays legacy for a legacy client', async () => {
        mockKeria({ mode: 'legacy' });
        const c = await client(AuthMode.SignedHeaders);
        const request = await c.createSignedRequest(
            'aid1',
            'http://example.com/test',
            init()
        );
        assert.equal(request.headers.get(HEADER_SIG_SENDER), AID1);
        assert.match(
            request.headers.get('Signature')!,
            /^indexed="\?0";signify="0B/
        );
    });

    test('signs with the single effective signer (profile R4)', async () => {
        mockKeria({ mode: 'legacy' });
        const c = await client(AuthMode.SignedHeaders);
        const state = mockGetAID.state as { k: string[]; kt: unknown };
        const saved = { k: state.k, kt: state.kt };
        const other = 'DGd-3Zx6b7ql1gnccAXOgBHVTgMUrPicoXIFe8FA7eYq';
        const sign = () =>
            c.createSignedRequest('aid1', 'http://example.com/test', init(), {
                authMode: AuthMode.RFC9421,
            });
        try {
            // A passcode-rotated shape: only key 0 satisfies ['1','0'].
            state.k = [saved.k[0], other];
            state.kt = ['1', '0'];
            const signed = await sign();
            const other_ = new Verfer({ qb64: other });
            await expect(verifyThirdParty(signed)).resolves.toBeDefined();
            await expect(verifyThirdParty(signed, other_)).rejects.toThrow(
                /does not verify/
            );
            // Either of two keys suffices: no single effective signer.
            state.kt = '1';
            expect(await refusalCode(sign())).toBe('unsupported-signer');
        } finally {
            state.k = saved.k;
            state.kt = saved.kt;
        }
    });

    test('refuses ESSR', async () => {
        mockKeria({ mode: 'legacy' });
        const c = await client(AuthMode.SignedHeaders);
        await expect(
            c.createSignedRequest('aid1', 'http://example.com/test', init(), {
                authMode: AuthMode.ESSR,
            })
        ).rejects.toThrowError('createSignedRequest does not support ESSR.');
    });
});
