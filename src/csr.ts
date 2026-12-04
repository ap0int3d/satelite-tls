import { webcrypto } from 'node:crypto';
import * as x509 from '@peculiar/x509';

x509.cryptoProvider.set(webcrypto as unknown as Crypto);

/** A key of the module's own, in memory only, and the certificate signing request for it (contract §3.6). */
export interface KeyAndCsr {
  /** PKCS#8 PEM, for Node's TLS. Never written to disk, never logged. */
  keyPem: string;
  csrPem: string;
  /** The public key, DER (SubjectPublicKeyInfo): what the certificate must carry. */
  publicKeySpki: Buffer;
}

function pemOf(label: string, der: Buffer): string {
  const body = der.toString('base64').replace(/(.{64})/g, '$1\n').replace(/\n$/, '');
  return `-----BEGIN ${label}-----\n${body}\n-----END ${label}-----\n`;
}

/** An ECDSA P-256 key, as the contract recommends, and a CSR for it. The names it states are the core's to ignore. */
export async function createKeyAndCsr(moduleCode: string): Promise<KeyAndCsr> {
  const keys = (await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])) as unknown as CryptoKeyPair;
  const csr = await x509.Pkcs10CertificateRequestGenerator.create({
    name: `CN=${moduleCode}`,
    keys,
    signingAlgorithm: { name: 'ECDSA', hash: 'SHA-256' },
  });
  const pkcs8 = Buffer.from(await webcrypto.subtle.exportKey('pkcs8', keys.privateKey as unknown as webcrypto.CryptoKey));
  const spki = Buffer.from(await webcrypto.subtle.exportKey('spki', keys.publicKey as unknown as webcrypto.CryptoKey));
  return { keyPem: pemOf('PRIVATE KEY', pkcs8), csrPem: csr.toString('pem'), publicKeySpki: spki };
}
