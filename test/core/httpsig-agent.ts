/**
 * The agent's side of the KERI profile of RFC 9421, for tests only. signify-ts
 * is a client: it signs requests and verifies responses. These helpers play
 * KERIA, checking a client's signed request and signing the response to it,
 * with nothing but the RFC 9421 signature base and a key, so that a test of
 * the client never trusts the client's own code to judge its output.
 */
import {
    ByteSequence,
    Item,
    Parameters,
    parseDictionary,
    serializeDictionary,
} from 'structured-headers';
import { fromByteArray, toByteArray } from 'base64-js';
import {
    ComponentIdentifier,
    normalizeComponent,
    contentDigest,
    signatureBase,
    signatureParameters,
} from '../../src/keri/core/httpsig.ts';
import { b } from '../../src/keri/core/core.ts';
import { Signer } from '../../src/keri/core/signer.ts';
import { Verfer } from '../../src/keri/core/verfer.ts';

/** A request as the agent received it, with the content it carried. */
export interface ReceivedRequest {
    method: string;
    url: string;
    headers: Headers;
    body: Uint8Array | string | null;
}

/**
 * Verify a client's canonical request signature under `verfer`: rebuild the
 * signature base from the covered components the request names and check the
 * Ed25519 signature over it. Returns the covered component names, the
 * signature parameters and the base; throws when the request is unsigned or
 * the signature does not verify.
 */
export function checkRequest(
    request: ReceivedRequest,
    verfer: Verfer
): { components: string[]; params: Parameters; base: string } {
    const input = request.headers.get('signature-input');
    const signature = request.headers.get('signature');
    if (input === null || signature === null) {
        throw new Error('The request carries no canonical signature.');
    }
    const [[label, member]] = Array.from(parseDictionary(input));
    const [items, params] = member as [Item[], Parameters];
    const sig = parseDictionary(signature).get(label) as Item;
    const base = signatureBase({
        components: items,
        params,
        request: {
            method: request.method,
            url: request.url,
            headers: request.headers,
        },
    });
    // RFC 8941 §4.2.7 tolerates a Byte Sequence without its = padding.
    const b64 = (sig[0] as ByteSequence).toBase64();
    const raw = toByteArray(b64.padEnd(Math.ceil(b64.length / 4) * 4, '='));
    if (!verfer.verify(raw, b(base))) {
        throw new Error('The request signature does not verify.');
    }
    return { components: items.map(([name]) => String(name)), params, base };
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
