import { createHmac, timingSafeEqual } from 'node:crypto';

/**
 * HS256 tokens, written here rather than taken from a JWT library: this package is meant for every module,
 * official or not, and asks nothing of its framework. The format is the public standard; what matters is that
 * verification checks the algorithm, the signature in constant time, the audience, the subject and the expiry.
 */

const base64url = (value: string | Buffer): string => Buffer.from(value).toString('base64url');

export function signHs256(
  claims: Record<string, unknown>,
  secret: string,
  options: { subject: string; audience: string; expiresInSeconds: number },
): string {
  const now = Math.floor(Date.now() / 1000);
  const header = base64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const payload = base64url(JSON.stringify({ ...claims, sub: options.subject, aud: options.audience, iat: now, exp: now + options.expiresInSeconds }));
  const signature = base64url(createHmac('sha256', secret).update(`${header}.${payload}`).digest());
  return `${header}.${payload}.${signature}`;
}

/** The claims of a token signed with `secret` for this audience and subject, still valid; null for anything else. */
export function verifyHs256(token: string, secret: string, expected: { audience: string; subject: string }): Record<string, unknown> | null {
  if (typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [header, payload, signature] = parts as [string, string, string];
  try {
    const head = JSON.parse(Buffer.from(header, 'base64url').toString('utf8')) as { alg?: unknown };
    if (head.alg !== 'HS256') return null;
  } catch {
    return null;
  }
  const expectedSignature = Buffer.from(createHmac('sha256', secret).update(`${header}.${payload}`).digest('base64url'));
  const given = Buffer.from(signature);
  if (given.length !== expectedSignature.length || !timingSafeEqual(given, expectedSignature)) return null;
  let claims: Record<string, unknown>;
  try {
    claims = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as Record<string, unknown>;
  } catch {
    return null;
  }
  const audiences = Array.isArray(claims['aud']) ? claims['aud'] : [claims['aud']];
  if (!audiences.includes(expected.audience)) return null;
  if (claims['sub'] !== expected.subject) return null;
  if (typeof claims['exp'] !== 'number' || claims['exp'] < Math.floor(Date.now() / 1000)) return null;
  return claims;
}
