import assert from 'node:assert/strict';
import { X509Certificate } from 'node:crypto';
import { createServer, type Server } from 'node:https';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, it } from 'node:test';
import { CORE_SERVICE_AUDIENCE, MODULE_CERTIFICATE_AUDIENCE } from '@satelite/contract';
import { Agent, fetch } from 'undici';
import { activeModuleTls, fetchCore, ModuleTls, ModuleTlsError, setActiveModuleTls, signHs256 } from './index';
import { startFakeCertificateCore, TestAuthority, type FakeCertificateCore } from './testing';

const SECRET = 'a'.repeat(64);
const quiet = { info() {}, warn() {}, error() {} };

describe('ModuleTls: the module’s side of the encrypted link (contract §3.6)', () => {
  let core: FakeCertificateCore | undefined;
  let tls: ModuleTls | undefined;
  const servers: Server[] = [];

  afterEach(async () => {
    for (const server of servers.splice(0)) await new Promise<void>((resolve) => server.close(() => resolve()));
    await tls?.close();
    tls = undefined;
    setActiveModuleTls(undefined);
    await core?.close();
    core = undefined;
  });

  const obtain = (url: string, extra: Partial<Parameters<typeof ModuleTls.obtain>[0]> = {}) =>
    ModuleTls.obtain({ coreUrl: url, moduleCode: 'acme', serviceSecret: SECRET, logger: quiet, retryDelayMs: 10, ...extra });

  async function serveWith(module: ModuleTls): Promise<{ server: Server; url: string }> {
    const server = createServer(module.httpsOptions(), (_req, res) => res.end('ok'));
    module.serve(server);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    servers.push(server);
    return { server, url: `https://127.0.0.1:${(server.address() as AddressInfo).port}` };
  }

  it('obtains a certificate for its own key, signed by the authority, and serves with it', async () => {
    core = await startFakeCertificateCore({ moduleCode: 'acme', secret: SECRET });
    tls = await obtain(core.url);
    assert.equal(tls.mode, 'tls');
    assert.equal(tls.ca, core.authority.certificatePem);
    const { url } = await serveWith(tls);
    const response = await fetch(url, { dispatcher: new Agent({ connect: { ca: core.authority.certificatePem } }) });
    assert.equal(await response.text(), 'ok', 'a client trusting the authority reaches the module, host name checked');
  });

  it('calls the core afterwards with the core’s certificate checked against the authority', async () => {
    core = await startFakeCertificateCore({ moduleCode: 'acme', secret: SECRET });
    tls = await obtain(core.url);
    const response = await tls.fetch('/core/connections?type=x', { headers: { authorization: 'Bearer x' } });
    assert.equal(response.status, 200);
  });

  it('refuses a core whose certificate another authority signed, once the authority is known', async () => {
    core = await startFakeCertificateCore({ moduleCode: 'acme', secret: SECRET });
    tls = await obtain(core.url);
    const impostor = await TestAuthority.create('Impostor');
    const identity = await impostor.serverIdentity(['127.0.0.1']);
    const server = createServer({ key: identity.keyPem, cert: identity.certificatePem }, (_req, res) => res.end('{}'));
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    servers.push(server);
    const port = (server.address() as AddressInfo).port;
    const withImpostor = await ModuleTls.obtain({ coreUrl: core.url, moduleCode: 'acme', serviceSecret: SECRET, logger: quiet });
    // Same authority as before; the impostor's port is called with it, and refused.
    await assert.rejects(fetch(`https://127.0.0.1:${port}/core/x`, { dispatcher: withImpostor.dispatcher() }));
    await withImpostor.close();
  });

  it('sends nothing but its certificate token before it holds a verified authority', async () => {
    core = await startFakeCertificateCore({ moduleCode: 'acme', secret: SECRET, script: ['unavailable', 'forged_disable', 'valid'] });
    tls = await obtain(core.url);
    assert.ok(core.requests.length >= 3);
    for (const request of core.requests) {
      assert.equal(request.certificateRequest, true);
      assert.equal(request.audience, MODULE_CERTIFICATE_AUDIENCE);
    }
  });

  describe('discards an answer the proof does not vouch for, and asks again', () => {
    for (const forged of ['forged_disable', 'replayed_proof', 'swapped_authority', 'mode_mismatch', 'wrong_key'] as const) {
      it(forged, async () => {
        core = await startFakeCertificateCore({ moduleCode: 'acme', secret: SECRET, script: [forged === 'replayed_proof' ? 'valid' : forged, ...(forged === 'replayed_proof' ? ['replayed_proof' as const] : [])] });
        if (forged === 'replayed_proof') {
          // A first, genuine exchange, whose proof is then replayed to a second request.
          const first = await obtain(core.url);
          await first.close();
        }
        const warnings: string[] = [];
        tls = await obtain(core.url, { logger: { ...quiet, warn: (fields) => warnings.push(String(fields['reason'])) } });
        assert.equal(tls.mode, 'tls', 'never turned to plain HTTP by an answer it could not trust');
        assert.equal(tls.ca, core.authority.certificatePem, 'the authority kept is the genuine one');
        assert.ok(warnings.includes('INVALID_PROOF') || warnings.includes('INVALID_ANSWER'), warnings.join(','));
      });
    }
  });

  it('turns to plain HTTP when the core says so, with a valid proof', async () => {
    core = await startFakeCertificateCore({ moduleCode: 'acme', secret: SECRET, mode: 'disable', plain: true });
    tls = await obtain(core.url);
    assert.equal(tls.mode, 'disable');
    assert.throws(() => tls!.httpsOptions());
    assert.equal(tls.dispatcher(), undefined);
  });

  it('waits while no address is registered for it, then obtains its certificate', async () => {
    core = await startFakeCertificateCore({ moduleCode: 'acme', secret: SECRET, script: ['not_registered', 'not_registered', 'valid'] });
    const reasons: string[] = [];
    tls = await obtain(core.url, { logger: { ...quiet, warn: (fields) => reasons.push(String(fields['reason'])) } });
    assert.equal(tls.mode, 'tls');
    assert.deepEqual(reasons, ['BACKEND_ADDRESS_NOT_REGISTERED'], 'said once, not at every attempt');
  });

  it('refuses to go on with an http CORE_URL when the core encrypts: no token would go in clear', async () => {
    core = await startFakeCertificateCore({ moduleCode: 'acme', secret: SECRET, plain: true });
    await assert.rejects(obtain(core.url), (error: ModuleTlsError) => error.code === 'CORE_URL_NOT_HTTPS');
  });

  it('gives up when told to stop before it got a certificate', async () => {
    core = await startFakeCertificateCore({ moduleCode: 'acme', secret: SECRET, script: Array(1000).fill('not_registered') });
    const controller = new AbortController();
    setTimeout(() => controller.abort(new Error('stopping')), 50);
    await assert.rejects(obtain(core.url, { signal: controller.signal }), /stopping/);
  });

  it('renews from renew_after with a new key, hands it to the server, without a restart', async () => {
    core = await startFakeCertificateCore({ moduleCode: 'acme', secret: SECRET, renewAfterMs: 300 });
    tls = await obtain(core.url);
    const { url } = await serveWith(tls);
    const peer = async () => {
      const response = await fetch(url, { dispatcher: new Agent({ connect: { ca: core!.authority.certificatePem } }) });
      await response.text();
    };
    await peer();
    const firstNotAfter = tls.notAfter!.getTime();
    const firstCert = tls.httpsOptions().cert;
    await new Promise((resolve) => setTimeout(resolve, 900));
    assert.ok(core.issued >= 2, `renewed (${core.issued} certificates given)`);
    assert.notEqual(tls.httpsOptions().cert, firstCert);
    assert.notEqual(new X509Certificate(tls.httpsOptions().cert).serialNumber, new X509Certificate(firstCert).serialNumber);
    assert.ok(tls.notAfter!.getTime() >= firstNotAfter);
    await peer();
  });

  it('does not renew at once, again and again, when the core gives a renew_after already past', async () => {
    core = await startFakeCertificateCore({ moduleCode: 'acme', secret: SECRET, lifetimeMs: 60_000, renewAfterMs: -120_000 });
    tls = await obtain(core.url);
    await serveWith(tls);
    await new Promise((resolve) => setTimeout(resolve, 500));
    assert.equal(core.issued, 1, 'one certificate, renewed at half of what is left (30 s), not in a loop');
  });

  it('keeps serving with the certificate it holds while renewal fails, and tries again', async () => {
    core = await startFakeCertificateCore({ moduleCode: 'acme', secret: SECRET, renewAfterMs: 100 });
    tls = await obtain(core.url, { renewalRetryMs: 100 });
    await serveWith(tls);
    core.script.push('unavailable', 'forged_disable');
    const errors: string[] = [];
    (tls as unknown as { logger: typeof quiet }).logger = { ...quiet, error: (fields: Record<string, unknown>) => errors.push(String(fields['reason'])) } as never;
    await new Promise((resolve) => setTimeout(resolve, 900));
    assert.ok(errors.length >= 2, errors.join(','));
    assert.equal(tls.mode, 'tls');
    assert.ok(core.issued >= 2, 'renewed once the core answered properly again');
  });
});

describe('fetchCore: calls to the core', () => {
  afterEach(() => setActiveModuleTls(undefined));

  it('refuses to call an https core before the module holds its certificate', async () => {
    assert.equal(activeModuleTls(), undefined);
    await assert.rejects(fetchCore('https://127.0.0.1:1', '/core/connections'), /no certificate from the core yet/);
  });

  it('calls an http core in clear when nothing was obtained (a core that does not encrypt, or tests)', async () => {
    const core = await startFakeCertificateCore({ moduleCode: 'acme', secret: SECRET, plain: true });
    try {
      const token = signHs256({}, SECRET, { subject: 'acme', audience: CORE_SERVICE_AUDIENCE, expiresInSeconds: 60 });
      const response = await fetchCore(core.url, '/core/connections', { headers: { authorization: `Bearer ${token}` } });
      assert.equal(response.status, 200);
    } finally {
      await core.close();
    }
  });
});
