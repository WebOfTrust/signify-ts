import { assert, describe, it } from 'vitest';
import {
    HttpSigError,
    contentDigest,
    matchContentDigest,
    parseContentDigest,
} from '../../src/keri/core/httpsig.ts';

// RFC 9421 Appendix B.2's test-request body and its published sha-512
// Content-Digest, checked against https://www.rfc-editor.org/rfc/rfc9421.txt.
const RFC_REQUEST_BODY = '{"hello": "world"}';
const RFC_REQUEST_DIGEST =
    'sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:';
// RFC 9421 §2.4's response body and its published sha-512 Content-Digest.
const RFC_RESPONSE_BODY =
    '{"busy": true, "message": "Your call is very important to us"}';
const RFC_RESPONSE_DIGEST =
    'sha-512=:0Y6iCBzGg5rZtoXS95Ijz03mslf6KAMCloESHObfwnHJDbkkWWQz6PhhU9kxsTbARtY2PTBOzq24uJFpHsMuAg==:';

function matches(header: string, body: string): boolean {
    return matchContentDigest(parseContentDigest(header), body);
}

describe('contentDigest', () => {
    it('computes sha-256 per RFC 9530 Figure 12', () => {
        assert.equal(
            contentDigest('{"hello": "world"}\n'),
            'sha-256=:RK/0qy18MlBSVnWgjwz6lZEWjP/lF5HF9bvEF8FabDg=:'
        );
    });

    it('computes sha-512 as the RFC 9421 test request publishes it', () => {
        assert.equal(
            contentDigest(RFC_REQUEST_BODY, 'sha-512'),
            RFC_REQUEST_DIGEST
        );
    });

    it('computes sha-512 over bytes as the RFC 9421 test response publishes it', () => {
        const bytes = new TextEncoder().encode(RFC_RESPONSE_BODY);
        assert.equal(contentDigest(bytes, 'sha-512'), RFC_RESPONSE_DIGEST);
    });
});

describe('matchContentDigest', () => {
    it('matches a sha-256 digest of the body', () => {
        assert.isTrue(
            matches(contentDigest(RFC_REQUEST_BODY), RFC_REQUEST_BODY)
        );
    });

    it('matches a sha-512 digest of the body', () => {
        assert.isTrue(matches(RFC_REQUEST_DIGEST, RFC_REQUEST_BODY));
    });

    it('refuses a body that differs by one trailing space', () => {
        const header = contentDigest(RFC_REQUEST_BODY);
        assert.isFalse(matches(header, `${RFC_REQUEST_BODY} `));
    });

    it('requires every recognized member to match, not just one', () => {
        const header = `${contentDigest(RFC_REQUEST_BODY)}, ${contentDigest('x', 'sha-512')}`;
        assert.isFalse(matches(header, RFC_REQUEST_BODY));
    });
});

describe('parseContentDigest', () => {
    it('ignores a member of an algorithm it does not know (RFC 9530 §2)', () => {
        const digests = parseContentDigest(
            `md5=:AAAA:, ${contentDigest(RFC_REQUEST_BODY)}`
        );
        assert.deepEqual(Array.from(digests.keys()), ['sha-256']);
    });

    it('reads a member whose Byte Sequence lacks its = padding', () => {
        const unpadded = RFC_REQUEST_DIGEST.replace(/=+:$/, ':');
        assert.isTrue(matches(unpadded, RFC_REQUEST_BODY));
    });

    it('refuses a field with no algorithm it can check as malformed-digest', () => {
        assert.throws(
            () => parseContentDigest('md5=:AAAA:'),
            HttpSigError,
            /no supported algorithm/
        );
    });

    it('refuses a recognized member that is not a Byte Sequence', () => {
        assert.throws(
            () => parseContentDigest('sha-256="abc"'),
            HttpSigError,
            /not a Byte Sequence/
        );
    });

    it('refuses a field that is not an RFC 8941 Dictionary', () => {
        assert.throws(
            () => parseContentDigest('not a dictionary!'),
            HttpSigError,
            /not a Dictionary/
        );
    });

    it('refuses a malformed member even beside one that would mismatch', () => {
        // The whole field is parsed before anything is compared, so the
        // malformed sha-512 is what is reported, not the sha-256 mismatch.
        const header = `${contentDigest('x')}, sha-512="abc"`;
        assert.throws(
            () => parseContentDigest(header),
            HttpSigError,
            /not a Byte Sequence/
        );
    });

    it('tags every refusal with the profile code malformed-digest', () => {
        try {
            parseContentDigest('md5=:AAAA:');
            assert.fail('expected a refusal');
        } catch (e) {
            assert.equal((e as HttpSigError).code, 'malformed-digest');
        }
    });

    it('recognizes only its own algorithms, never a prototype property', () => {
        // The algorithm is peer input, so it must not reach Object.prototype.
        for (const algorithm of ['constructor', 'tostring', 'hasownproperty']) {
            assert.throws(
                () => parseContentDigest(`${algorithm}=:YQ==:`),
                HttpSigError,
                /no supported algorithm/,
                algorithm
            );
        }
    });
});
