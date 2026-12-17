import {
    afterEach,
    assert,
    beforeAll,
    describe,
    expect,
    test,
    vi,
} from 'vitest';
import { AuthMode, SignifyClient } from '../../src/keri/app/clienting.ts';
import { Controller } from '../../src/keri/app/controller.ts';
import {
    HttpSigAuthenticator,
    SignedHeaderAuthenticator,
} from '../../src/keri/core/authing.ts';
import {
    HEADER_SIG_INPUT,
    HEADER_SIG_SENDER,
    HEADER_SIG_TIME,
} from '../../src/keri/core/httping.ts';
import { Tier } from '../../src/keri/core/salter.ts';
import { checkRequest, signResponseAs } from '../core/httpsig-agent.ts';
import {
    AGENT,
    CONTROLLER,
    agentSigner,
    bran,
    client,
    mockKeria,
    refusalCode,
    setUpKeys,
    url,
} from './keria-rfc9421.ts';

const boot_url = 'http://127.0.0.1:3903';

beforeAll(setUpKeys);

afterEach(() => {
    vi.restoreAllMocks();
});

describe('opt-in', () => {
    test('legacy stays the default', async () => {
        mockKeria({ mode: 'legacy' });
        const c = new SignifyClient(url, bran, Tier.low, boot_url);
        assert.equal(c.authMode, AuthMode.SignedHeaders);
        await c.connect();
        assert.instanceOf(c.authn, SignedHeaderAuthenticator);
    });

    test('AuthMode.RFC9421 selects the canonical authenticator', async () => {
        mockKeria({ mode: 'canonical' });
        const c = await client();
        assert.instanceOf(c.authn, HttpSigAuthenticator);
    });
});

describe('SignifyClient.fetch in canonical mode', () => {
    test('signs a GET that KERIA verifies, and accepts the signed reply', async () => {
        const keria = mockKeria({ mode: 'canonical' });
        const c = await client();
        const res = await c.fetch('/identifiers?last=5', 'GET', undefined);
        assert.deepEqual(await res.json(), { done: true });

        const request = keria.spy.mock.calls.at(-1)![0] as Request;
        assert.isFalse(request.headers.has(HEADER_SIG_SENDER));
        assert.isFalse(request.headers.has(HEADER_SIG_TIME));
        assert.isFalse(request.headers.has('Content-Digest'));
        assert.match(
            request.headers.get(HEADER_SIG_INPUT)!,
            /^signify=\("@method" "@authority" "@path" "@query"\);created=\d+;nonce="[\w-]{22}";alg="ed25519";keyid="ELI7pg979AdhmvrjDeam2eAO2SR5niCgnjAJXJHtJose"$/
        );
        const v = keria.verified.at(-1) as ReturnType<typeof checkRequest>;
        assert.equal(v.params.get('keyid'), CONTROLLER);
        assert.include(v.base, '"@query": ?last=5');
    });

    test('covers a body with Content-Digest', async () => {
        const keria = mockKeria({ mode: 'canonical' });
        const c = await client();
        await c.fetch('/oobis', 'POST', { alias: 'wit' });
        const request = keria.spy.mock.calls.at(-1)![0] as Request;
        assert.match(request.headers.get('Content-Digest')!, /^sha-256=:/);
        const v = keria.verified.at(-1) as ReturnType<typeof checkRequest>;
        assert.include(v.components, 'content-digest');
        assert.equal(await request.text(), '{"alias":"wit"}');
    });

    test('refuses a legacy reply and does not fall back', async () => {
        const keria = mockKeria({ mode: 'legacy' });
        const c = await client();
        expect(
            await refusalCode(c.fetch('/identifiers', 'GET', undefined))
        ).toBe('mode-mismatch');
        assert.equal(keria.calls(), 1);
    });

    test('an unsigned 401 is an authentication failure', async () => {
        const keria = mockKeria({ mode: 'unsigned', status: 401 });
        const c = await client();
        expect(
            await refusalCode(c.fetch('/identifiers', 'GET', undefined))
        ).toBe('unauthenticated');
        assert.equal(keria.calls(), 1);
    });

    test('any other unsigned reply is refused', async () => {
        mockKeria({ mode: 'unsigned' });
        const c = await client();
        expect(
            await refusalCode(c.fetch('/identifiers', 'GET', undefined))
        ).toBe('missing-signature');
    });

    test('a replaced response body is refused', async () => {
        mockKeria({ mode: 'tampered' });
        const c = await client();
        expect(
            await refusalCode(c.fetch('/identifiers', 'GET', undefined))
        ).toBe('digest-mismatch');
    });

    test('a signed error reply still surfaces as an HTTP error', async () => {
        mockKeria({ mode: 'canonical', status: 400 });
        const c = await client();
        await expect(
            c.fetch('/identifiers', 'GET', undefined)
        ).rejects.toThrowError(/^HTTP GET \/identifiers - 400/);
    });
});

describe('HttpSigAuthenticator', () => {
    test('binds the reply to the content it signed, and knows no other request', async () => {
        const authn = new HttpSigAuthenticator(
            new Controller(bran, Tier.low).signer,
            agentSigner.verfer,
            { clock: () => 1700000000 }
        );
        const request = await authn.prepare(
            new Request(url + '/oobis', { method: 'POST', body: '{"a":1}' }),
            CONTROLLER,
            AGENT
        );
        const reply = (req: Request, sent: string) => {
            const headers = signResponseAs(
                { signer: agentSigner, keyid: AGENT, created: 1700000000 },
                {
                    method: req.method,
                    url: req.url,
                    headers: req.headers,
                    body: sent,
                },
                200,
                '{}'
            );
            return new Response('{}', { status: 200, headers });
        };
        const ok = await authn.verify(
            request,
            reply(request, '{"a":1}'),
            CONTROLLER,
            AGENT
        );
        assert.equal(ok.status, 200);

        // A Request that prepare did not sign has no known content, so its
        // reply cannot be bound to it: an error, not a request assumed empty.
        const stranger = new Request(url + '/oobis', { method: 'GET' });
        await expect(
            authn.verify(stranger, reply(request, '{"a":1}'), CONTROLLER, AGENT)
        ).rejects.toThrowError(/needs the Request that prepare signed/);
    });
});

describe('HttpSigAuthenticator.verify', () => {
    const authn = () =>
        new HttpSigAuthenticator(
            new Controller(bran, Tier.low).signer,
            agentSigner.verfer,
            { clock: () => 1700000000 }
        );
    const reply = (req: Request, status: number, body: string | null) => {
        const headers = signResponseAs(
            { signer: agentSigner, keyid: AGENT, created: 1700000000 },
            {
                method: req.method,
                url: req.url,
                headers: req.headers,
                body: '',
            },
            status,
            body,
            new Headers({ 'X-Kept': 'yes' })
        );
        return new Response(body, { status, statusText: 'Fine', headers });
    };

    test('reads the body once and hands back an equivalent response', async () => {
        const a = authn();
        for (const [status, body] of [
            [200, '{"done":true}'],
            [204, null],
        ] as const) {
            const req = await a.prepare(
                new Request(url + '/identifiers', { method: 'GET' }),
                CONTROLLER,
                AGENT
            );
            const response = reply(req, status, body);
            const clone = vi.spyOn(response, 'clone');
            const out = await a.verify(req, response, CONTROLLER, AGENT);
            expect(clone).not.toHaveBeenCalled();
            assert.equal(out.status, status);
            assert.equal(out.statusText, 'Fine');
            assert.equal(out.headers.get('X-Kept'), 'yes');
            assert.equal(await out.text(), body ?? '');
        }
    });
});

describe('HttpSigAuthenticator clock', () => {
    test('floors a fractional clock to whole seconds for created', async () => {
        const authn = new HttpSigAuthenticator(
            new Controller(bran, Tier.low).signer,
            agentSigner.verfer,
            { clock: () => 1700000000.7 }
        );
        const request = await authn.prepare(
            new Request(url + '/identifiers', { method: 'GET' }),
            CONTROLLER,
            AGENT
        );
        assert.match(
            request.headers.get(HEADER_SIG_INPUT)!,
            /;created=1700000000;/
        );
    });
});
