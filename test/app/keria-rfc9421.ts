/**
 * A mock KERIA for the client tests of canonical mode: fetch is stubbed so
 * that each request is checked by the test agent and answered in the mode a
 * test asks for.
 */
import libsodium from 'libsodium-wrappers-sumo';
import { vi } from 'vitest';
import { AuthMode, SignifyClient } from '../../src/keri/app/clienting.ts';
import { Controller } from '../../src/keri/app/controller.ts';
import { SignedHeaderAuthenticator } from '../../src/keri/core/authing.ts';
import {
    HEADER_SIG_SENDER,
    HEADER_SIG_TIME,
} from '../../src/keri/core/httping.ts';
import { Salter, Tier } from '../../src/keri/core/salter.ts';
import { Signer } from '../../src/keri/core/signer.ts';
import { Verfer } from '../../src/keri/core/verfer.ts';
import {
    ReceivedRequest,
    checkRequest,
    signResponseAs,
} from '../core/httpsig-agent.ts';
import { mockConnect, mockGetAID } from './test-utils.ts';
export { refusalCode } from '../core/httpsig-vectors.ts';

/** The KERIA URLs and passcode the other client tests use. */
export const url = 'http://127.0.0.1:3901';
const boot_url = 'http://127.0.0.1:3903';
export const bran = '0123456789abcdefghijk';
/** The controller AID bran yields, and the agent mockConnect describes. */
export const CONTROLLER = 'ELI7pg979AdhmvrjDeam2eAO2SR5niCgnjAJXJHtJose';
export const AGENT = 'EEXekkGu9IAzav6pZVJhkLnjtjM5v3AcyA-pdKUcaGei';

/** How the mock KERIA answers: signed in either mode, unsigned, or signed and then altered. */
export type Reply = 'canonical' | 'legacy' | 'unsigned' | 'tampered';

/** The agent's signer, set by {@link setUpKeys}. */
export let agentSigner: Signer;
let controllerVerfer: Verfer;

/** What the agent made of a request: its covered names and base, or why not. */
export type Checked = ReturnType<typeof checkRequest> | Error;

/**
 * A stand-in for a KERIA that speaks canonical mode. It checks each request
 * against the controller's key with the test agent, records the result, and
 * answers with a response signed in the mode `reply.mode` asks for.
 */
export function mockKeria(reply: { mode: Reply; status?: number }) {
    const verified: Checked[] = [];
    const spy = vi.spyOn(globalThis, 'fetch');
    spy.mockImplementation(async (input, init) => {
        const request =
            input instanceof Request ? input : new Request(input, init);
        const target = new URL(request.url);
        if (target.pathname.startsWith('/agent')) {
            return Response.json(mockConnect, { status: 202 });
        }
        const received: ReceivedRequest = {
            method: request.method,
            url: request.url,
            headers: request.headers,
            body: new Uint8Array(await request.clone().arrayBuffer()),
        };
        try {
            verified.push(checkRequest(received, controllerVerfer));
        } catch (e) {
            verified.push(e as Error);
        }

        const payload = target.pathname.startsWith('/identifiers/aid1')
            ? mockGetAID
            : { done: true };
        const text = JSON.stringify(payload);
        const status = reply.status ?? 200;
        const headers = new Headers({ 'Content-Type': 'application/json' });
        if (reply.mode === 'legacy') {
            headers.set(HEADER_SIG_SENDER, AGENT);
            headers.set(
                HEADER_SIG_TIME,
                new Date().toISOString().replace('Z', '000+00:00')
            );
            const signed = await new SignedHeaderAuthenticator(
                agentSigner,
                agentSigner.verfer
            ).prepare(
                new Request(request.url, { headers, method: request.method }),
                AGENT,
                AGENT
            );
            return new Response(text, { status, headers: signed.headers });
        }
        const signed =
            reply.mode === 'unsigned'
                ? headers
                : signResponseAs(
                      {
                          signer: agentSigner,
                          keyid: AGENT,
                          created: Math.floor(Date.now() / 1000),
                      },
                      received,
                      status,
                      text,
                      headers
                  );
        return new Response(
            reply.mode === 'tampered' ? '{"done": false}' : text,
            { status, headers: signed }
        );
    });
    const calls = () =>
        spy.mock.calls.filter(
            ([input]) =>
                !String((input as Request).url ?? input).includes('/agent')
        ).length;
    return { spy, verified, calls };
}

/** Make the keys the mock KERIA signs and checks with; call in beforeAll. */
export async function setUpKeys(): Promise<void> {
    await libsodium.ready;
    // The agent key mockConnect's agent state commits to; test-utils.ts
    // signs its legacy responses with the same one.
    const salter = new Salter({ qb64: '0AAwMTIzNDU2Nzg5YWJjZGVm' });
    agentSigner = salter.signer(
        'A',
        true,
        'agentagent-ELI7pg979AdhmvrjDeam2eAO2SR5niCgnjAJXJHtJose00',
        Tier.low
    );
    controllerVerfer = new Controller(bran, Tier.low).signer.verfer;
}

/** A client of the mock KERIA, connected, in `mode`. */
export async function client(
    mode: AuthMode = AuthMode.RFC9421
): Promise<SignifyClient> {
    const c = new SignifyClient(url, bran, Tier.low, boot_url, [], mode);
    await c.connect();
    return c;
}
