import { fetch as undiciFetch, type RequestInit, type Response } from 'undici';
import { ModuleTls } from './module-tls';

export { ModuleTls, ModuleTlsError, publicKeyOf, type ModuleTlsLogger, type ModuleTlsOptions, type RenewableServer } from './module-tls';
export { createKeyAndCsr, type KeyAndCsr } from './csr';
export { signHs256, verifyHs256 } from './jwt';

let active: ModuleTls | undefined;

/** The module's link with the core, once obtained at start-up: what `fetchCore` goes through from then on. */
export function setActiveModuleTls(tls: ModuleTls | undefined): void {
  active = tls;
}

export function activeModuleTls(): ModuleTls | undefined {
  return active;
}

/**
 * Calls the core at `coreUrl` + `path`, the way contract §3.6 wants:
 * - once the module holds its certificate, over TLS checked against the authority, host name included;
 * - in clear only towards an `http://` core, which is a core that does not encrypt (or a module's own tests);
 * - **never** towards an `https://` core before the authority is known: the call is refused, so that no service
 *   token leaves the module over a connection whose other end nobody has checked.
 */
export function fetchCore(coreUrl: string, path: string, init: Omit<RequestInit, 'dispatcher'> = {}): Promise<Response> {
  if (active) return active.fetch(path, init);
  if (coreUrl.startsWith('https://')) {
    return Promise.reject(new Error('the module has no certificate from the core yet: no call goes to an https core before that (contract §3.6)'));
  }
  return undiciFetch(`${coreUrl.replace(/\/$/, '')}${path}`, init);
}
