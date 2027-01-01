// Signs a statement with sigchain, a private Sigstore instance: a certificate
// authority and a timestamp authority that speak Sigstore's own APIs, and no
// public log. Nothing about the repository or its packages is published.
//
// Each authority gets a GitHub OIDC token of its own, for its own audience, so
// neither can use its caller's token at the other. The key is made here, used
// once, and never written to disk.
'use strict';

const { createHash, generateKeyPairSync, sign, X509Certificate } = require('node:crypto');
const { request } = require('./request.js');
const { secureUrl, serverMessage } = require('./attach.js');

const PAYLOAD = 'application/vnd.in-toto+json';

// Production's addresses. Empty until the instance is in service.
const PRODUCTION = { ca: '', tsa: '' };

// Where the authorities are, or null when there is no instance to sign with.
function authorities({ ca = '', tsa = '' } = {}) {
  if (Boolean(ca) !== Boolean(tsa)) throw new Error('set sigchain-ca-url and sigchain-tsa-url together');
  const urls = ca ? { ca, tsa } : PRODUCTION;
  if (!urls.ca) return null;
  const at = { ca: secureUrl(urls.ca, 'sigchain-ca-url'), tsa: secureUrl(urls.tsa, 'sigchain-tsa-url') };
  if (new URL(at.ca).origin === new URL(at.tsa).origin) throw new Error('the two authorities of sigchain must be two hosts');
  return at;
}

const NOT_IN_SERVICE = 'a private repository is signed for with sigchain, Artify\'s private Sigstore instance, and that is not in service yet. ' +
  'Attach the SBOM alone until then. Public Sigstore works, but publishes the repository\'s name for good: see sigstore-instance in the README';

const pae = (payload) => Buffer.concat([Buffer.from(`DSSEv1 ${PAYLOAD.length} ${PAYLOAD} ${payload.length} `), payload]);

async function post(url, init, what, want, io) {
  const { status, body } = await request(url, { ...init, method: 'POST', redirect: 'manual' }, `artify-attest: ${what}`, io);
  if (status !== want) throw new Error(`${what} answered ${status}: ${serverMessage(body)}`);
  return body;
}

// The Sigstore bundle of an in-toto statement. `idToken` gives the job's OIDC
// token for an audience: an authority's is its own origin.
async function signStatement(statement, { ca, tsa }, idToken, io) {
  const identity = await idToken(new URL(ca).origin);
  const { sub } = JSON.parse(Buffer.from(identity.split('.')[1], 'base64url').toString('utf8'));
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const answer = await post(`${ca}/api/v2/signingCert`, {
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      credentials: { oidcIdentityToken: identity },
      publicKeyRequest: {
        publicKey: { algorithm: 'ECDSA', content: publicKey.export({ type: 'spki', format: 'pem' }) },
        proofOfPossession: sign('sha256', Buffer.from(sub), privateKey).toString('base64'),
      },
    }),
  }, 'sigchain\'s certificate authority', 200, io);
  const [pem] = JSON.parse(answer.toString('utf8')).signedCertificateDetachedSct?.chain?.certificates ?? [];
  if (!pem) throw new Error('sigchain\'s certificate authority sent no certificate');
  const certificate = new X509Certificate(pem);
  const spki = (key) => key.export({ type: 'spki', format: 'der' });
  if (!spki(certificate.publicKey).equals(spki(publicKey))) throw new Error('sigchain\'s certificate is not for the key it was asked for');

  const signature = sign('sha256', pae(statement), privateKey);
  const timestamp = await post(`${tsa}/api/v1/timestamp`, {
    headers: { 'content-type': 'application/json', authorization: `Bearer ${await idToken(new URL(tsa).origin)}` },
    body: JSON.stringify({ artifactHash: createHash('sha256').update(signature).digest('base64'), hashAlgorithm: 'sha256', certificates: true }),
  }, 'sigchain\'s timestamp authority', 201, io);

  return {
    mediaType: 'application/vnd.dev.sigstore.bundle.v0.3+json',
    verificationMaterial: {
      certificate: { rawBytes: certificate.raw.toString('base64') },
      timestampVerificationData: { rfc3161Timestamps: [{ signedTimestamp: timestamp.toString('base64') }] },
    },
    dsseEnvelope: { payload: statement.toString('base64'), payloadType: PAYLOAD, signatures: [{ sig: signature.toString('base64') }] },
  };
}

module.exports = { signStatement, authorities, NOT_IN_SERVICE };
