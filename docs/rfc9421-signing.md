# Signing with RFC 9421

signify-ts can sign its requests to KERIA with RFC 9421 HTTP Message Signatures, under a KERI profile of that RFC, and check that KERIA's responses are signed the same way. This page tells you how to turn that on, what changes when you do, and what each refusal means when one comes back. It ends with a map of the code, in the order it's easiest to read.

## What it is and why

Signify's legacy signature, `AuthMode.SignedHeaders`, covers the method, the path and two headers, `Signify-Resource` and `Signify-Timestamp`. It doesn't cover the query string, and it doesn't cover the body, whatever the method. A request that creates a KERI event, such as an inception or a rotation, carries the event's own signatures in its body, so the event itself can't be altered unnoticed. Nothing protects the rest of that body, or a body that carries no event at all, such as an OOBI to resolve or a contact's details. KERIA routes on query parameters and acts on bodies, so anything between your client and your agent that can rewrite a request can change what it asks for without breaking the signature. A response is signed the same thin way: neither its status nor its body is covered.

Canonical mode, the name the profile gives to RFC 9421 signing, closes both gaps. A request's signature covers its method, its authority (host and port), its path, its query and, through a `Content-Digest` header ([RFC 9530](https://www.rfc-editor.org/rfc/rfc9530)), its body. A response's signature covers its own status and body, and it also covers the method, path, query and digest of the request it answers.

That last part is what makes a response trustworthy. A legacy response covers only the method and path of the request it answers, so it's a note saying which counter it came from. A canonical response is a receipt that quotes your order, query and body digest included. It can't be stapled to a different order, because the quote wouldn't match. It can be stapled to an identical order placed a few minutes later, though: nothing in this version detects a replayed response to a request with the same method, path, query and body, as long as the copy is still fresh. The profile accepts that limitation in [§3](https://github.com/bakobo/fiki/blob/keri-profile-v1.2.1/docs/keri-profile.md#3-covered-components): the worst it allows is a stale read, and an event built from stale key state fails when it's submitted. The `nonce` each side sends is there so that a replay cache can be added later, but nothing checks it yet. Checking it means remembering every nonce seen within the window, and the profile leaves that for a later version ([§1](https://github.com/bakobo/fiki/blob/keri-profile-v1.2.1/docs/keri-profile.md#1-why-and-scope)).

The profile, at [`keri-profile-v1.2.1`](https://github.com/bakobo/fiki/blob/keri-profile-v1.2.1/docs/keri-profile.md), uses [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421) as written and fills in the choices the RFC leaves to an application. `keyid` is the signer's AID. The only algorithm is Ed25519. Exactly one of the signer's current keys must be able to sign for it alone, which rules out a multisig group but not a controller whose passcode has been rotated (R4 in [§7](https://github.com/bakobo/fiki/blob/keri-profile-v1.2.1/docs/keri-profile.md#7-where-the-profile-is-keri-flavoured) of the profile). And every failure has one neutral code, so that [keripy](https://github.com/WebOfTrust/keripy), KERIA and signify-ts refuse the same message with the same code. This page cites the profile by section, as "profile [§6](https://github.com/bakobo/fiki/blob/keri-profile-v1.2.1/docs/keri-profile.md#6-freshness)".

## Turning it on

Canonical mode is opt-in. Pass `AuthMode.RFC9421` as the last argument when you make the client:

```ts
import { AuthMode, SignifyClient, Tier, ready } from 'signify-ts';

await ready();
const client = new SignifyClient(
    url,
    bran,
    Tier.low,
    bootUrl,
    [],
    AuthMode.RFC9421
);
await client.connect();
```

From then on, `client.fetch` and everything built on it signs in canonical mode and refuses any response that isn't canonical. The default stays `AuthMode.SignedHeaders` until a KERIA release verifies canonical requests. The KERIA side is [WebOfTrust/keria#473](https://github.com/WebOfTrust/keria/pull/473), which was still open when this was written, and there's no way yet to ask an agent whether it has it. `connect()` succeeds against an agent that doesn't, because the state it fetches isn't signed. The first signed request after it is then refused as `mode-mismatch`, which is the sign to switch back.

On the wire, a canonical request carries two headers in place of `Signify-Resource` and `Signify-Timestamp`, plus `Content-Digest` when it has a body. Here they are for a POST, from the shared test vectors (the `response-to-post` case of [`test/vectors/keri-rfc9421/responses.json`](../test/vectors/keri-rfc9421/responses.json)):

```
Content-Digest: sha-256=:3VcGxkKDopHfemF5ycL6Dulrq/cfyzj8j7Cmpinje2E=:
Signature-Input: signify=("@method" "@authority" "@path" "@query" "content-digest");created=1700000000;nonce="RyT5t_EMa7q6j_SaKRbqcg";alg="ed25519";keyid="ELLKuZrOw7_eNOyM2TXu5j2YHnEyHnpM1iTUKf4Dxgtx"
Signature: signify=:HqcYDOsvdJNcl0hApDigf3euUa6j8kPFffh8UNEdAHKdr0DTI/Er9n+cmQnhfbHBVhJ4YI6Jn7Xrt8BosGfNDw==:
```

The agent's response carries the same three headers. Its covered list names its own status and digest, and each `;req` names a part of the request it answers:

```
Content-Digest: sha-256=:7t4SNaEB27F0UdeTfYsVSyxmmWS759lx1HSAx9DKHtk=:
Signature-Input: signify=("@status" "@method";req "@path";req "@query";req "content-digest" "content-digest";req);created=1700000000;nonce="pwM_IyBpER4rUrfVpqIHIQ";alg="ed25519";keyid="EIhwv8kMnCY92GevqHtBlMT8cQD96m3XkNav--Ti-4Q6"
Signature: signify=:ywkpZ9BzJ06ZltuSG6MsKzjxOCdLCnNF8uzjIZFV2gid6DHAgpfRwQAsEx9rVWaVbJIe2Ec0PhMDzdAnFD+LDA==:
```

A few things behave differently once you switch.

- Your clock matters. A response is accepted only if its `created` time is no more than 360 seconds behind your clock (300, plus 60 of skew) and no more than 60 seconds ahead of it (profile [§6](https://github.com/bakobo/fiki/blob/keri-profile-v1.2.1/docs/keri-profile.md#6-freshness)). So a client whose clock runs more than a minute slow refuses every fresh response, while one that runs a few minutes fast doesn't notice. `SignifyClient` uses these values as they are; it has no option to change them.
- A legacy response is refused, not tolerated. If the agent answers in the old scheme, you get `mode-mismatch`, and the client doesn't fall back to legacy and try again. That's deliberate (profile [§8](https://github.com/bakobo/fiki/blob/keri-profile-v1.2.1/docs/keri-profile.md#8-legacy-mode-mode-selection-and-transition)): an automatic fallback is a downgrade that anyone able to forge one response could trigger. If you need to talk to an older agent, configure the client with `AuthMode.SignedHeaders`.
- An unsigned 401 is reported as `unauthenticated`. KERIA can't sign a refusal it makes before it knows which agent you are, so the client reports an unsigned 401 as a failed authentication rather than as a missing signature. Its body isn't trusted.
- A signed error is still an error. If a response verifies but its status is 400 or 500, you get the same `HTTP GET /path - 400 ...` error that legacy mode gives.

To sign a request for someone other than your agent, pass the mode to `createSignedRequest`:

```ts
const request = await client.createSignedRequest(
    'alice',
    'https://verifier.example/hello?x=1',
    {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ greeting: 'hi' }),
    },
    { authMode: AuthMode.RFC9421 }
);
const response = await fetch(request);
```

The request is signed as `alice`'s AID. The receiver takes the key from the AID itself when `alice` is non-transferable (a prefix starting `B`), and otherwise from the key state it holds for `alice`, which it needs to have. When you leave `authMode` out, `createSignedRequest` follows the client: canonical for a client made with `AuthMode.RFC9421`, legacy otherwise. A Python receiver can check it with [keripy](https://github.com/WebOfTrust/keripy)'s `verifyRequest` in [`keri/end/httpsigning.py`](https://github.com/WebOfTrust/keripy/blob/5ea254f7e378767b8ef593e17c0682c1eb4b7614/src/keri/end/httpsigning.py), which is [WebOfTrust/keripy#1769](https://github.com/WebOfTrust/keripy/pull/1769).

## When something is refused

Every refusal is an `HttpSigRefusal`, exported from `signify-ts`, and its `code` property is one of `HTTPSIG_REFUSAL_CODES`. Its message starts with the code and goes on to name the specific problem, such as the window a stale `created` fell outside. Check `code` in your program, and read the message when you're debugging.

```ts
import { HttpSigRefusal } from 'signify-ts';

try {
    await client.identifiers().list();
} catch (e) {
    if (e instanceof HttpSigRefusal) {
        console.error(e.code); // such as 'signature-stale'
    }
    throw e;
}
```

Most of these come from checking a response. A few come from signing. When a response has more than one problem, the code you get is the first check in profile [§9](https://github.com/bakobo/fiki/blob/keri-profile-v1.2.1/docs/keri-profile.md#9-refusals)'s order that fails, which is also the order of this table.

| Code                        | What it usually means                                                                                                                                                 |
| --------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `unauthenticated`           | The agent answered with an unsigned 401: it didn't accept the request. The reason is on the agent's side, in its logs. Check that it supports canonical mode.         |
| `missing-signature`         | The response isn't signed. Something in front of KERIA, such as a proxy or load balancer, may have answered instead of it.                                            |
| `missing-signature-input`   | The response has a `Signature` but no `Signature-Input`. Something in between dropped a header.                                                                       |
| `malformed-signature`       | The `Signature` header is neither canonical nor legacy. It was damaged in transit.                                                                                    |
| `mode-mismatch`             | The agent answered in the legacy scheme, so it doesn't speak canonical mode. Upgrade the agent, or configure the client with `AuthMode.SignedHeaders`.                |
| `malformed-signature-input` | `Signature-Input` can't be read, or carries a parameter the profile doesn't allow.                                                                                    |
| `malformed-signature-label` | The response doesn't carry exactly one signature.                                                                                                                     |
| `missing-signature-label`   | `Signature-Input` and `Signature` don't share a label.                                                                                                                |
| `malformed-signature-value` | The signature isn't valid base64, or isn't 64 bytes.                                                                                                                  |
| `duplicate-component`       | The response's covered list names a component twice.                                                                                                                  |
| `unsupported-component`     | The response covers something the profile doesn't allow, such as a request component without `;req`.                                                                 |
| `insufficient-coverage`     | The response leaves out its status, the request's method, path or query, its own digest when it has a body, or the request's digest when the request had one (profile [§3](https://github.com/bakobo/fiki/blob/keri-profile-v1.2.1/docs/keri-profile.md#3-covered-components)). From signing, see the note below. |
| `malformed-key`             | The response's `keyid` isn't a well-formed AID, or names a key no honest signer could have.                                                                           |
| `unknown-key`               | The response was signed by an AID other than your agent's. It came from somewhere else, or you're connected to a different agent than you think.                      |
| `unsupported-signer`        | From `createSignedRequest`: the AID has no single key that can sign for it alone, such as a multisig group (profile [§7](https://github.com/bakobo/fiki/blob/keri-profile-v1.2.1/docs/keri-profile.md#7-where-the-profile-is-keri-flavoured), R4). Use legacy mode for such an AID.         |
| `unsupported-algorithm`     | The signature claims an algorithm other than Ed25519, or the key isn't Ed25519.                                                                                       |
| `missing-component`         | The response covers a header it doesn't carry, such as a `Content-Digest` something removed.                                                                          |
| `signature-mismatch`        | The signature doesn't verify. Something changed what it covers, such as the status or a header, or the response answers a different request.                          |
| `signature-stale`           | The response's `created` is outside the window around your clock. Check the clock on both machines.                                                                  |
| `signature-expired`         | The response carries an `expires` time that has passed.                                                                                                               |
| `malformed-digest`          | A covered `Content-Digest`, the response's or the request's, can't be read, or names no algorithm the client can check.                                              |
| `digest-mismatch`           | The body doesn't match its digest. Something rewrote the response body in transit, such as a proxy that re-encodes JSON.                                              |
| `uncovered-body`            | Signing only: a request with a body whose signature doesn't cover `content-digest`. See the note below.                                                              |

`uncovered-body` and the signing case of `insufficient-coverage` guard against a covered list that leaves out the body or the minimum the profile requires. You won't see them through `SignifyClient`, whose default list always satisfies both. They exist because `signRequest` takes a covered list as an argument. The package doesn't export `signRequest`, so outside the tests no caller can pass one.

The codes that describe the shape of a response, from `malformed-signature-input` to `insufficient-coverage`, and `unsupported-algorithm`, point more often to the agent's version than to the network. Report them with the response headers.

## How it works

The code is in four source files, and it's easiest to read in this order. Each step builds on the one before it. Its tests say what has to hold, so read them first.

1. The signature base. `signatureBase` in [`src/keri/core/httpsig.ts`](../src/keri/core/httpsig.ts) builds the text [RFC 9421 §2.5](https://www.rfc-editor.org/rfc/rfc9421#section-2.5) says gets signed, with no KERI in it at all. Its tests in [`test/core/httpsig-base.test.ts`](../test/core/httpsig-base.test.ts) reproduce the RFC's own example byte for byte, and run `rfc9421.json` from the shared vectors.
2. The body digest. `contentDigest`, `parseContentDigest` and `matchContentDigest` in the same file implement RFC 9530. Tests are in [`test/core/httpsig-digest.test.ts`](../test/core/httpsig-digest.test.ts).
3. Checking a response. `verifyResponse` in [`src/keri/core/httpsigning.ts`](../src/keri/core/httpsigning.ts) is where the profile lives: the checks of profile [§9](https://github.com/bakobo/fiki/blob/keri-profile-v1.2.1/docs/keri-profile.md#9-refusals) in order, the response minimum, freshness, and the expected-AID check. `resolveKeyid` turns a `keyid` into a key, and `effectiveKeyIndex` finds the single signer R4 asks for. The tests in [`test/core/httpsig-response.test.ts`](../test/core/httpsig-response.test.ts) get their responses from a test agent, [`test/core/httpsig-agent.ts`](../test/core/httpsig-agent.ts), which signs with nothing but the signature base and a key, so the client's code never judges its own output. [`test/core/httpsig-response-vectors.test.ts`](../test/core/httpsig-response-vectors.test.ts) runs `responses.json` and the response cases of `refusals.json`, except one that answers a legacy request, which a client in canonical mode never sends.
4. Signing a request. `signRequest`, in the same file, chooses the covered list and the parameters and produces the three headers. The test agent checks its output in [`test/core/httpsig-request.test.ts`](../test/core/httpsig-request.test.ts), and [`test/core/httpsig-request-vectors.test.ts`](../test/core/httpsig-request-vectors.test.ts) reproduces the signable cases of `requests.json` byte for byte. The file says why the rest aren't signable.
5. The client. `HttpSigAuthenticator` in [`src/keri/core/authing.ts`](../src/keri/core/authing.ts) joins the two halves. `prepare` signs a request and remembers its content, and `verify` binds the response to that content. `AuthMode.RFC9421` in [`src/keri/app/clienting.ts`](../src/keri/app/clienting.ts) selects it. The tests in [`test/app/clienting-rfc9421.test.ts`](../test/app/clienting-rfc9421.test.ts) run a whole `SignifyClient` against a stubbed KERIA, in [`test/app/keria-rfc9421.ts`](../test/app/keria-rfc9421.ts).
6. Signing for third parties. `createSignedRequest` in `clienting.ts` signs as one of your identifiers rather than as the controller, using the key R4 picks. Tests are in [`test/app/clienting-signed-request.test.ts`](../test/app/clienting-signed-request.test.ts).

signify-ts is only a client. The other side of each exchange, which verifies requests and signs responses, is in [keripy](https://github.com/WebOfTrust/keripy)'s [`keri/end/httpsigning.py`](https://github.com/WebOfTrust/keripy/blob/5ea254f7e378767b8ef593e17c0682c1eb4b7614/src/keri/end/httpsigning.py) ([WebOfTrust/keripy#1769](https://github.com/WebOfTrust/keripy/pull/1769)) and in KERIA ([WebOfTrust/keria#473](https://github.com/WebOfTrust/keria/pull/473)). If you read Python, that module's `effectiveVerfer` does the job of `effectiveKeyIndex` here, and its `verifyRequest` is what checks your client's requests.

## Shared test vectors

The vectors in [`test/vectors/keri-rfc9421/`](../test/vectors/keri-rfc9421/) are verbatim copies of [fiki](https://www.npmjs.com/package/@bakobo/fiki)'s, at tag `keri-profile-v1.2.1`, and [keripy](https://github.com/WebOfTrust/keripy) carries the same files. fiki is an RFC 9421 implementation that shares no code with signify-ts or keripy. The [README](../test/vectors/keri-rfc9421/README.md) beside the vectors says which cases run where, and why the request-verification cases run only in keripy.
