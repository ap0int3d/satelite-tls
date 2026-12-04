import { createHash, randomBytes, webcrypto } from 'node:crypto';
import { createServer as createHttpServer, type IncomingMessage, type Server as HttpServer, type ServerResponse } from 'node:http';
import { createServer as createHttpsServer, type Server as HttpsServer } from 'node:https';
import type { AddressInfo } from 'node:net';
import * as x509 from '@peculiar/x509';
import {
  MODULE_CERTIFICATE_AUDIENCE,
  MODULE_CERTIFICATE_PROOF_AUDIENCE,
  type ModuleCertificateProofClaims,
  type ModuleCertificateResponse,
} from '@satelite/contract';
import { signHs256, verifyHs256 } from './jwt';

/**
 * Test tools for the encrypted link (contract 2.2, §3.6): an authority, and a stand-in for the core's
 * `POST /core/module-certificate` that can also misbehave — forge a proof, send someone else's answer, refuse —
 * which is what a module's own tests and the conformance suite need to see it refuse.
 */

x509.cryptoProvider.set(webcrypto as unknown as Crypto);

const sha256 = (text: string): string => createHash('sha256').update(text, 'utf8').digest('hex');

function pemOf(label: string, der: ArrayBuffer): string {
  const body = Buffer.from(der).toString('base64').replace(/(.{64})/g, '$1\n').replace(/\n$/, '');
  return `-----BEGIN ${label}-----\n${body}\n-----END ${label}-----\n`;
}

function serial(): string {
  const bytes = randomBytes(16);
  bytes[0] = bytes[0]! & 0x7f;
  return bytes.toString('hex');
}

const nameOf = (host: string): x509.JsonGeneralName =>
  /^[0-9.]+$/.test(host) || host.includes(':') ? { type: 'ip', value: host.replace(/^\[|\]$/g, '') } : { type: 'dns', value: host };

/** An authority for tests: it signs certificates for a public key and the names given. */
export class TestAuthority {
  private constructor(
    readonly certificatePem: string,
    private readonly certificate: x509.X509Certificate,
    private readonly keys: CryptoKeyPair,
  ) {}

  static async create(name = 'Test authority'): Promise<TestAuthority> {
    const keys = (await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])) as unknown as CryptoKeyPair;
    const certificate = await x509.X509CertificateGenerator.createSelfSigned({
      serialNumber: serial(),
      name: `CN=${name}`,
      notBefore: new Date(Date.now() - 60_000),
      notAfter: new Date(Date.now() + 365 * 24 * 3600 * 1000),
      keys,
      signingAlgorithm: { name: 'ECDSA', hash: 'SHA-256' },
      extensions: [
        new x509.BasicConstraintsExtension(true, undefined, true),
        new x509.KeyUsagesExtension(x509.KeyUsageFlags.keyCertSign | x509.KeyUsageFlags.cRLSign, true),
      ],
    });
    return new TestAuthority(certificate.toString('pem'), certificate, keys);
  }

  /** A server certificate for `publicKey` (a CSR's, or a key of the test's own) naming `hosts`. */
  async issue(publicKey: x509.PublicKey | CryptoKey, hosts: string[], lifetimeMs: number, commonName = 'test'): Promise<string> {
    const certificate = await x509.X509CertificateGenerator.create({
      serialNumber: serial(),
      subject: `CN=${commonName}`,
      issuer: this.certificate.subject,
      notBefore: new Date(Date.now() - 60_000),
      notAfter: new Date(Date.now() + lifetimeMs),
      signingAlgorithm: { name: 'ECDSA', hash: 'SHA-256' },
      publicKey,
      signingKey: this.keys.privateKey,
      extensions: [
        new x509.BasicConstraintsExtension(false, undefined, true),
        new x509.KeyUsagesExtension(x509.KeyUsageFlags.digitalSignature | x509.KeyUsageFlags.keyEncipherment, true),
        new x509.ExtendedKeyUsageExtension([x509.ExtendedKeyUsage.serverAuth]),
        new x509.SubjectAlternativeNameExtension(hosts.map(nameOf)),
      ],
    });
    return certificate.toString('pem');
  }

  /** A key and a certificate for a server of the test's own (the fake core's port, a fake module…). */
  async serverIdentity(hosts: string[], lifetimeMs = 3600_000): Promise<{ keyPem: string; certificatePem: string }> {
    const keys = (await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])) as unknown as CryptoKeyPair;
    const keyPem = pemOf('PRIVATE KEY', await webcrypto.subtle.exportKey('pkcs8', keys.privateKey as unknown as webcrypto.CryptoKey));
    return { keyPem, certificatePem: await this.issue(keys.publicKey, hosts, lifetimeMs) };
  }
}

/** What the fake core answers a certificate request with, one answer per request, in order; then `valid` for good. */
export type FakeAnswer =
  | 'valid'
  /** A `mode: "disable"` answer whose proof is signed with another secret: someone in the way turning encryption off. */
  | 'forged_disable'
  /** A valid-looking answer whose proof is for another request (replayed from an earlier exchange). */
  | 'replayed_proof'
  /** A certificate from another authority, with the authority it came from, under a proof that vouches for the real ones. */
  | 'swapped_authority'
  /** A proof that says `tls` on an answer that says `disable`. */
  | 'mode_mismatch'
  /** A certificate for another key than the CSR's, properly vouched for: a core that mixed up two modules. */
  | 'wrong_key'
  | 'not_registered'
  | 'unavailable';

export interface FakeCertificateCore {
  /** `https://127.0.0.1:<port>` (or `http://` with `plain: true`). */
  url: string;
  authority: TestAuthority;
  /** Every request reaching the fake core: the audience of the token it carried, and whether that was a certificate request. */
  requests: { path: string; audience: string | null; certificateRequest: boolean; at: number }[];
  /** How many valid certificates it gave. */
  issued: number;
  /** When it gave each valid certificate (ms since the epoch). */
  issuedAt: number[];
  /** The answers to give next, in order. */
  script: FakeAnswer[];
  close(): Promise<void>;
}

/**
 * Stands in for the core's side of contract §3.6, and records every request. Answers `/core/module-certificate`
 * per `script`, and every other `/core/*` route with `200 {}` once authenticated with an ordinary service token,
 * so that a module's first calls can be watched.
 */
export async function startFakeCertificateCore(options: {
  moduleCode: string;
  secret: string;
  /** The names the module's certificate carries: its registered address's host. */
  moduleHosts?: string[];
  mode?: 'tls' | 'disable';
  lifetimeMs?: number;
  /** From issuance to `renew_after`; half the lifetime by default. */
  renewAfterMs?: number;
  script?: FakeAnswer[];
  /** Serve in clear: a core that does not encrypt, or a misconfigured one. */
  plain?: boolean;
  /** Extra routes, answered before the fixture's own. Return true when handled. */
  handle?: (req: IncomingMessage, res: ServerResponse, body: string) => boolean | Promise<boolean>;
  /** Where to listen: any free port on 127.0.0.1 by default. */
  port?: number;
  host?: string;
}): Promise<FakeCertificateCore> {
  const authority = await TestAuthority.create();
  const identity = await authority.serverIdentity(['127.0.0.1', 'localhost']);
  const lifetimeMs = options.lifetimeMs ?? 30 * 24 * 3600 * 1000;
  const state: FakeCertificateCore = {
    url: '',
    authority,
    requests: [],
    issued: 0,
    issuedAt: [],
    script: [...(options.script ?? [])],
    close: async () => undefined,
  };
  let previousProof: string | undefined;

  const send = (res: ServerResponse, status: number, body: unknown) => {
    res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body));
  };
  const proof = (claims: ModuleCertificateProofClaims, secret = options.secret) =>
    signHs256({ ...claims }, secret, { subject: 'core', audience: MODULE_CERTIFICATE_PROOF_AUDIENCE, expiresInSeconds: 300 });

  async function answerCertificate(csrPem: string, res: ServerResponse): Promise<void> {
    const next = state.script.shift() ?? 'valid';
    const csrSha256 = sha256(csrPem);
    if (next === 'not_registered') return send(res, 409, { code: 'BACKEND_ADDRESS_NOT_REGISTERED' });
    if (next === 'unavailable') return send(res, 503, { code: 'UNAVAILABLE' });
    if (next === 'forged_disable') {
      return send(res, 200, { mode: 'disable', proof: proof({ mode: 'disable', csr_sha256: csrSha256 }, 'a-secret-the-attacker-made-up') });
    }
    if ((options.mode ?? 'tls') === 'disable' || next === 'mode_mismatch') {
      const claimed = next === 'mode_mismatch' ? 'tls' : 'disable';
      return send(res, 200, { mode: 'disable', proof: proof({ mode: claimed, csr_sha256: csrSha256 }) });
    }
    const csr = new x509.Pkcs10CertificateRequest(csrPem);
    const hosts = options.moduleHosts ?? ['127.0.0.1'];
    let certificate: string;
    let ca = authority.certificatePem;
    if (next === 'wrong_key') {
      const other = await authority.serverIdentity(hosts, lifetimeMs);
      certificate = other.certificatePem;
    } else {
      certificate = await authority.issue(csr.publicKey, hosts, lifetimeMs, options.moduleCode);
    }
    let claimedCertificate = certificate;
    let claimedCa = ca;
    if (next === 'swapped_authority') {
      const intruder = await TestAuthority.create('Intruder');
      certificate = await intruder.issue(csr.publicKey, hosts, lifetimeMs, options.moduleCode);
      ca = intruder.certificatePem;
    }
    const body: ModuleCertificateResponse = {
      mode: 'tls',
      certificate,
      ca,
      not_after: new Date(Date.now() + lifetimeMs).toISOString(),
      renew_after: new Date(Date.now() + (options.renewAfterMs ?? lifetimeMs / 2)).toISOString(),
      proof: proof({ mode: 'tls', csr_sha256: csrSha256, certificate_sha256: sha256(claimedCertificate), ca_sha256: sha256(claimedCa) }),
    };
    if (next === 'replayed_proof' && previousProof) body.proof = previousProof;
    else if (next === 'replayed_proof') body.proof = proof({ mode: 'tls', csr_sha256: sha256('another request'), certificate_sha256: sha256(certificate), ca_sha256: sha256(ca) });
    if (next === 'valid') {
      state.issued += 1;
      state.issuedAt.push(Date.now());
      previousProof = body.proof;
    }
    return send(res, 200, body);
  }

  const handler = (req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => chunks.push(chunk));
    req.on('end', () => {
      void (async () => {
        const text = Buffer.concat(chunks).toString('utf8');
        const token = /^Bearer (\S+)$/.exec(String(req.headers.authorization ?? ''))?.[1] ?? '';
        const path = new URL(req.url ?? '/', 'http://core').pathname;
        let audience: string | null = null;
        try {
          audience = (JSON.parse(Buffer.from(token.split('.')[1] ?? '', 'base64url').toString('utf8')) as { aud?: string }).aud ?? null;
        } catch {
          audience = null;
        }
        const certificateRequest = path === '/core/module-certificate';
        state.requests.push({ path, audience, certificateRequest, at: Date.now() });
        if (options.handle && (await options.handle(req, res, text))) return;
        if (certificateRequest) {
          const claims = verifyHs256(token, options.secret, { audience: MODULE_CERTIFICATE_AUDIENCE, subject: options.moduleCode });
          let csr = '';
          try {
            csr = String((JSON.parse(text) as { csr?: unknown }).csr ?? '');
          } catch {
            csr = '';
          }
          if (!claims || claims['csr_sha256'] !== sha256(csr)) return send(res, 401, { code: 'INVALID_CERTIFICATE_TOKEN' });
          return answerCertificate(csr, res);
        }
        return send(res, 200, {});
      })().catch((error: unknown) => send(res, 500, { code: 'FAKE_CORE_ERROR', message: (error as Error).message }));
    });
  };

  const server: HttpServer | HttpsServer = options.plain
    ? createHttpServer(handler)
    : createHttpsServer({ key: identity.keyPem, cert: identity.certificatePem }, handler);
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(options.port ?? 0, options.host ?? '127.0.0.1', () => resolve());
  });
  state.url = `${options.plain ? 'http' : 'https'}://127.0.0.1:${(server.address() as AddressInfo).port}`;
  state.close = () =>
    new Promise<void>((resolve) => {
      server.closeAllConnections();
      server.close(() => resolve());
    });
  return state;
}
