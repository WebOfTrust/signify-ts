/**
 * The agent's side of the KERI profile of RFC 9421, for tests only. signify-ts
 * is a client: it signs requests and verifies responses. These helpers play
 * KERIA, checking a client's signed request and signing the response to it,
 * with nothing but the RFC 9421 signature base and a key, so that a test of
 * the client never trusts the client's own code to judge its output.
 */
import { ByteSequence, serializeDictionary } from 'structured-headers';
import { fromByteArray } from 'base64-js';
import {
    ComponentIdentifier,
    normalizeComponent,
    contentDigest,
    signatureBase,
    signatureParameters,
} from '../../src/keri/core/httpsig.ts';
import { b } from '../../src/keri/core/core.ts';
import { Signer } from '../../src/keri/core/signer.ts';

/** A request as the agent received it, with the content it carried. */
export interface ReceivedRequest {
    method: string;
    url: string;
    headers: Headers;
    body: Uint8Array | string | null;
}

/** What the agent signs a response with. */
export interface ResponseSigning {
    signer: Signer;
    /** The agent's AID, signed as `keyid`. */
    keyid: string;
    /** Seconds since the epoch. */
    created: number;
    /**
     * Covered components. Default: the profile's response minimum set for
     * this request and body (profile §3).
     */
    components?: ComponentIdentifier[];
    /** The `nonce` parameter. Default none. */
    nonce?: string;
}

/**
 * Sign a response to `request` the way KERIA does in canonical mode, and
 * return the headers to send: the given ones plus `Content-Digest` when a
 * body is covered, `Signature-Input` and `Signature`.
 */
export function signResponseAs(
    agent: ResponseSigning,
    request: ReceivedRequest,
    status: number,
    body: string | null,
    headers: Headers = new Headers()
): Headers {
    const out = new Headers(headers);
    const content = b(body ?? '');
    const sent =
        typeof request.body === 'string' ? b(request.body) : request.body;
    const components = agent.components ?? [
        '@status',
        '"@method";req',
        '"@path";req',
        '"@query";req',
        ...(content.length > 0 ? ['content-digest'] : []),
        ...(sent !== null && sent.length > 0 ? ['"content-digest";req'] : []),
    ];
    if (content.length > 0) out.set('content-digest', contentDigest(content));
    const params = signatureParameters({
        created: agent.created,
        nonce: agent.nonce,
        alg: 'ed25519',
        keyid: agent.keyid,
    });
    const items = components.map(normalizeComponent);
    const base = signatureBase({
        components: items,
        params,
        request: {
            method: request.method,
            url: request.url,
            headers: request.headers,
        },
        response: { status, headers: out },
    });
    const raw = agent.signer.sign(b(base)).raw;
    out.set(
        'signature-input',
        serializeDictionary(new Map([['signify', [items, params]]]))
    );
    out.set(
        'signature',
        serializeDictionary(
            new Map([
                ['signify', [new ByteSequence(fromByteArray(raw)), new Map()]],
            ])
        )
    );
    return out;
}
