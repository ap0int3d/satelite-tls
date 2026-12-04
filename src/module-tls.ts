import { createHash, createPublicKey, X509Certificate } from 'node:crypto';
import type { SecureContextOptions } from 'node:tls';
import {
  MODULE_CERTIFICATE_AUDIENCE,
  MODULE_CERTIFICATE_PROOF_AUDIENCE,
  type ModuleCertificateResponse,
  type ModuleTlsMode,
} from '@satelite/contract';
import { Agent, fetch as undiciFetch, type Dispatcher, type RequestInit, type Response } from 'undici';
import { createKeyAndCsr, type KeyAndCsr } from './csr';
import { signHs256, verifyHs256 } from './jwt';

/** What the module logs through: pino's shape (`logger.warn(fields, message)`), which a console stands in for. */
export interface ModuleTlsLogger {
  info(fields: Record<string, unknown>, message: string): void;
  warn(fields: Record<string, unknown>, message: string): void;
  error(fields: Record<string, unknown>, message: string): void;
}

export interface ModuleTlsOptions {
  /** `CORE_URL`: `https://…` while the core encrypts module traffic, the default as delivered. */
  coreUrl: string;
  moduleCode: string;
  /** `SERVICE_SECRET`: the secret this module shares with the core alone (contract §4.1). */
  serviceSecret: string;
  logger?: ModuleTlsLogger;
  /** Between two attempts at the first certificate. 10 seconds by default. */
  retryDelayMs?: number;
  /** Between two attempts at renewing, while the certificate in use lasts. 5 minutes by default. */
  renewalRetryMs?: number;
  /** Stops the attempts at the first certificate (a module shutting down before it got one). */
  signal?: AbortSignal;
}

/** Why an answer from the core was not used, or why it could not be had. Words carry no secret. */
export class ModuleTlsError extends Error {
  constructor(
    readonly code:
      | 'CORE_UNREACHABLE'
      | 'CORE_REFUSED'
      | 'MODULE_TLS_REQUIRED'
      | 'BACKEND_ADDRESS_NOT_REGISTERED'
      | 'CERTIFICATE_REFUSED'
      | 'INVALID_ANSWER'
      | 'INVALID_PROOF'
      | 'CORE_URL_NOT_HTTPS',
    message: string,
  ) {
    super(message);
    this.name = 'ModuleTlsError';
  }
}

interface Held {
  key: KeyAndCsr;
  certificatePem: string;
  caPem: string;
  notAfter: Date;
  renewAfter: Date;
}

const sha256 = (text: string): string => createHash('sha256').update(text, 'utf8').digest('hex');
/** The longest a Node timer can wait; a longer wait is made of several. */
const MAX_TIMER_MS = 2_147_483_647;

const consoleLogger: ModuleTlsLogger = {
  info: (fields, message) => console.info(message, fields),
  warn: (fields, message) => console.warn(message, fields),
  error: (fields, message) => console.error(message, fields),
};

/** Something with a TLS context to replace when the certificate is renewed: Node's `https.Server`, for one. */
export interface RenewableServer {
  setSecureContext(options: SecureContextOptions): void;
}

/**
 * The module's side of the encrypted link with the core (contract 2.2, §3.6).
 *
 * `ModuleTls.obtain()` is the first thing a module does, before it serves anything and before any other call to the
 * core: it makes a key in memory, asks the core for a certificate with a certificate token, and uses the answer only
 * once the core's proof, signed with the module's secret, vouches for every part of it — `mode` included, so that
 * nobody in the way can turn encryption off. Until then no other token leaves the module. Afterwards:
 * - `httpsOptions()` is what the module serves with, over TLS only;
 * - `fetch()` is how it calls the core, the core's certificate checked against the authority, host name included;
 * - `serve(server)` hands the renewed certificate to the server, without a restart, from `renew_after` on.
 */
export class ModuleTls {
  private held?: Held;
  private verified?: Agent;
  private timer?: NodeJS.Timeout;
  private closed = false;
  private readonly servers = new Set<RenewableServer>();
  private readonly coreUrl: string;
  private readonly logger: ModuleTlsLogger;

  private constructor(
    private readonly options: ModuleTlsOptions,
    readonly mode: ModuleTlsMode,
  ) {
    this.coreUrl = options.coreUrl.replace(/\/$/, '');
    this.logger = options.logger ?? consoleLogger;
  }

  /**
   * Asks the core for the module's certificate, again and again until a verified answer comes (the core may not be
   * up yet, or the module's address not registered yet). Throws only when `signal` aborts, or for a `CORE_URL`
   * that cannot work at all.
   */
  static async obtain(options: ModuleTlsOptions): Promise<ModuleTls> {
    const logger = options.logger ?? consoleLogger;
    const coreUrl = options.coreUrl.replace(/\/$/, '');
    if (!/^https?:\/\//.test(coreUrl)) {
      throw new ModuleTlsError('CORE_URL_NOT_HTTPS', 'CORE_URL must be an http(s) address');
    }
    // The first exchange cannot check who answers: it trusts nothing but the proof (contract §3.6).
    const unverified = coreUrl.startsWith('https://') ? new Agent({ connect: { rejectUnauthorized: false } }) : undefined;
    let lastCode: string | undefined;
    try {
      for (;;) {
        options.signal?.throwIfAborted();
        try {
          const { mode, held } = await ModuleTls.request(options, coreUrl, unverified);
          const tls = new ModuleTls(options, mode);
          if (held) tls.take(held);
          logger.info(
            { event: 'module_tls.ready', mode, not_after: held?.notAfter.toISOString() ?? null },
            mode === 'tls' ? 'Certificate from the core in place: serving over TLS only' : 'The core does not encrypt module traffic: serving plain HTTP',
          );
          return tls;
        } catch (error) {
          if (!(error instanceof ModuleTlsError)) throw error;
          if (error.code === 'CORE_URL_NOT_HTTPS') throw error;
          // Said once per kind of trouble, not at every attempt.
          if (error.code !== lastCode) {
            logger.warn({ event: 'module_tls.waiting', reason: error.code }, `No certificate from the core yet, trying again: ${error.message}`);
            lastCode = error.code;
          }
        }
        await new Promise<void>((resolve, reject) => {
          const timer = setTimeout(resolve, options.retryDelayMs ?? 10_000);
          options.signal?.addEventListener('abort', () => {
            clearTimeout(timer);
            reject(options.signal?.reason);
          }, { once: true });
        });
      }
    } finally {
      await unverified?.close().catch(() => undefined);
    }
  }

  /** One request, and its answer checked through and through. */
  private static async request(
    options: ModuleTlsOptions,
    coreUrl: string,
    dispatcher: Dispatcher | undefined,
  ): Promise<{ mode: ModuleTlsMode; held?: Held }> {
    const key = await createKeyAndCsr(options.moduleCode);
    const csrSha256 = sha256(key.csrPem);
    const token = signHs256({ csr_sha256: csrSha256 }, options.serviceSecret, {
      subject: options.moduleCode,
      audience: MODULE_CERTIFICATE_AUDIENCE,
      expiresInSeconds: 60,
    });
    let response: Response;
    try {
      response = await undiciFetch(`${coreUrl}/core/module-certificate`, {
        method: 'POST',
        headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
        body: JSON.stringify({ csr: key.csrPem }),
        redirect: 'error',
        signal: AbortSignal.timeout(15_000),
        dispatcher,
      });
    } catch (error) {
      const cause = (error as { cause?: { code?: string } }).cause?.code;
      throw new ModuleTlsError('CORE_UNREACHABLE', `the core does not answer at ${coreUrl}${cause ? ` (${cause})` : ''}`);
    }
    const text = await response.text();
    let body: Partial<ModuleCertificateResponse> & { code?: string; message?: string };
    try {
      body = JSON.parse(text) as typeof body;
    } catch {
      throw new ModuleTlsError('INVALID_ANSWER', `the answer at ${coreUrl} is not the core's (status ${response.status})`);
    }
    if (response.status !== 200) {
      if (body.code === 'MODULE_TLS_REQUIRED') {
        throw new ModuleTlsError('MODULE_TLS_REQUIRED', 'the core encrypts module traffic: CORE_URL must be its https address (the port reserved to the modules)');
      }
      if (body.code === 'BACKEND_ADDRESS_NOT_REGISTERED') {
        throw new ModuleTlsError('BACKEND_ADDRESS_NOT_REGISTERED', 'no address is registered for this module on the core yet (MODULE_BACKENDS)');
      }
      if (response.status === 401 || response.status === 403) {
        throw new ModuleTlsError('CORE_REFUSED', 'the core refuses this module’s credentials: check that SERVICE_SECRET is the one the core gave for this module');
      }
      if (response.status === 400) {
        throw new ModuleTlsError('CERTIFICATE_REFUSED', `the core refused the certificate request: ${String(body.message ?? body.code ?? 'no reason given')}`);
      }
      throw new ModuleTlsError('INVALID_ANSWER', `the core answered ${response.status}${body.code ? ` (${body.code})` : ''}`);
    }

    // Nothing in the answer is used before the proof vouches for it — the mode least of all.
    const claims = verifyHs256(String(body.proof ?? ''), options.serviceSecret, { audience: MODULE_CERTIFICATE_PROOF_AUDIENCE, subject: 'core' });
    if (!claims) {
      throw new ModuleTlsError('INVALID_PROOF', 'the answer’s proof is missing or not signed with this module’s secret: discarded');
    }
    if (claims['csr_sha256'] !== csrSha256) {
      throw new ModuleTlsError('INVALID_PROOF', 'the answer’s proof is for another request: discarded');
    }
    if (claims['mode'] !== body.mode) {
      throw new ModuleTlsError('INVALID_PROOF', 'the answer’s mode is not the one its proof states: discarded');
    }
    if (body.mode === 'disable') {
      return { mode: 'disable' };
    }
    if (body.mode !== 'tls' || typeof body.certificate !== 'string' || typeof body.ca !== 'string') {
      throw new ModuleTlsError('INVALID_ANSWER', 'the answer carries no certificate');
    }
    if (claims['certificate_sha256'] !== sha256(body.certificate) || claims['ca_sha256'] !== sha256(body.ca)) {
      throw new ModuleTlsError('INVALID_PROOF', 'the certificate or the authority is not the one the proof vouches for: discarded');
    }
    if (!coreUrl.startsWith('https://')) {
      // The core encrypts, and the module would call it in clear: not one token goes that way.
      throw new ModuleTlsError('CORE_URL_NOT_HTTPS', 'the core encrypts module traffic: CORE_URL must be its https address');
    }
    // Belt and braces: the certificate is for this module's key, signed by that authority, and valid now.
    let certificate: X509Certificate;
    let authority: X509Certificate;
    try {
      certificate = new X509Certificate(body.certificate);
      authority = new X509Certificate(body.ca);
    } catch {
      throw new ModuleTlsError('INVALID_ANSWER', 'the certificate or the authority does not read');
    }
    const certificateKey = certificate.publicKey.export({ type: 'spki', format: 'der' });
    if (!Buffer.from(certificateKey).equals(key.publicKeySpki)) {
      throw new ModuleTlsError('INVALID_ANSWER', 'the certificate is not for this module’s key');
    }
    if (!authority.ca || !certificate.verify(authority.publicKey)) {
      throw new ModuleTlsError('INVALID_ANSWER', 'the certificate is not signed by the authority given with it');
    }
    const now = Date.now();
    const notAfter = new Date(certificate.validTo);
    if (new Date(certificate.validFrom).getTime() > now + 5 * 60_000 || notAfter.getTime() <= now) {
      throw new ModuleTlsError('INVALID_ANSWER', 'the certificate is not valid now');
    }
    // A date that is not ahead, or not before expiry, is not followed: half of what is left instead. A renewal that
    // comes due at once would otherwise renew again at once, and again.
    const given = new Date(String(body.renew_after ?? '')).getTime();
    const sensible = Number.isFinite(given) && given > now && given < notAfter.getTime();
    const renewAfter = new Date(sensible ? given : now + (notAfter.getTime() - now) / 2);
    return {
      mode: 'tls',
      held: {
        key,
        certificatePem: body.certificate,
        caPem: body.ca,
        notAfter,
        renewAfter,
      },
    };
  }

  /** When the certificate in use expires; undefined in `disable` mode. */
  get notAfter(): Date | undefined {
    return this.held?.notAfter;
  }

  /** The authority's certificate (PEM), the one the core's certificate is checked against. */
  get ca(): string | undefined {
    return this.held?.caPem;
  }

  /** What the module's HTTPS server needs. Only in `tls` mode: in `disable` mode the module serves plain HTTP. */
  httpsOptions(): { key: string; cert: string; minVersion: 'TLSv1.2' } {
    if (!this.held) throw new Error('the core does not encrypt module traffic: serve plain HTTP');
    return { key: this.held.key.keyPem, cert: this.held.certificatePem, minVersion: 'TLSv1.2' };
  }

  /** Hands the renewed certificate to this server from now on, and starts the renewals. */
  serve(server: RenewableServer): void {
    this.servers.add(server);
    if (this.held && !this.timer && !this.closed) this.schedule(this.held.renewAfter);
  }

  /** What calls to the core go through: TLS checked against the authority, host name included; nothing in `disable` mode. */
  dispatcher(): Dispatcher | undefined {
    if (!this.held) return undefined;
    this.verified ??= new Agent({ connect: { ca: this.held.caPem, rejectUnauthorized: true, minVersion: 'TLSv1.2' } });
    return this.verified;
  }

  /** Calls the core (`CORE_URL` + path), checked as `dispatcher()` says. */
  fetch(path: string, init: Omit<RequestInit, 'dispatcher'> = {}): Promise<Response> {
    return undiciFetch(`${this.coreUrl}${path}`, { ...init, dispatcher: this.dispatcher() });
  }

  async close(): Promise<void> {
    this.closed = true;
    if (this.timer) clearTimeout(this.timer);
    this.servers.clear();
    await this.verified?.close().catch(() => undefined);
  }

  private take(held: Held): void {
    const caChanged = this.held !== undefined && this.held.caPem !== held.caPem;
    this.held = held;
    if (caChanged) {
      // A new authority, vouched for by the proof (contract §3.6): calls to the core check against it from now on.
      const old = this.verified;
      this.verified = undefined;
      void old?.close().catch(() => undefined);
    }
    for (const server of this.servers) server.setSecureContext(this.httpsOptions());
  }

  private schedule(at: Date): void {
    if (this.closed) return;
    const wait = Math.max(0, at.getTime() - Date.now());
    this.timer = setTimeout(() => (wait > MAX_TIMER_MS ? this.schedule(at) : void this.renew()), Math.min(wait, MAX_TIMER_MS));
    this.timer.unref();
  }

  /** From `renew_after`: a new key, a new certificate, the same checks; the old one serves until then. */
  private async renew(): Promise<void> {
    try {
      const { mode, held } = await ModuleTls.request(this.options, this.coreUrl, this.dispatcher());
      if (mode !== 'tls' || !held) {
        // Encryption turned off on the core since: the module keeps serving over TLS until it is restarted.
        this.logger.warn({ event: 'module_tls.renewal_disabled' }, 'The core no longer encrypts module traffic; restart the module to follow it');
        return;
      }
      this.take(held);
      this.logger.info({ event: 'module_tls.renewed', not_after: held.notAfter.toISOString() }, 'Certificate renewed');
      this.schedule(held.renewAfter);
    } catch (error) {
      this.logger.error(
        {
          event: 'module_tls.renewal_failed',
          reason: error instanceof ModuleTlsError ? error.code : 'error',
          not_after: this.held?.notAfter.toISOString(),
        },
        `Could not renew the certificate, trying again: ${error instanceof Error ? error.message : String(error)}`,
      );
      this.schedule(new Date(Date.now() + (this.options.renewalRetryMs ?? 5 * 60_000)));
    }
  }
}

/**
 * The key a module's PEM private key is, for checks in tests and tools: its public half, DER. Exposed so that a
 * module's own tests can compare without reimplementing it.
 */
export function publicKeyOf(keyPem: string): Buffer {
  return Buffer.from(createPublicKey(keyPem).export({ type: 'spki', format: 'der' }));
}
