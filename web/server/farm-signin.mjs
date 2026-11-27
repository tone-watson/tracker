/**
 * Farm central sign-in for a browser backend (contract: sys/api
 * docs/security/central-sign-in-v1.md). The browser is sent to
 * id.noiseflood.farm with S256 PKCE; the callback redeems the single-use code
 * with this server's confidential client credential. Passwords never reach
 * this app. Shared with dp's copy (code/dp/server); keep the two in step.
 */
import crypto from 'node:crypto';
import { HttpError } from './service-token.mjs';

export const AUTHORIZE_URL = 'https://id.noiseflood.farm/authorize';
export const SIGN_OUT_URL = 'https://id.noiseflood.farm/logout';
export const EXCHANGE_URL = 'https://noiseflood.farm/v1/auth/app-session/exchange';
const TOKEN = /^[A-Za-z0-9_-]{43}$/;

const random = () => crypto.randomBytes(32).toString('base64url');
const same = (a, b) => typeof a === 'string' && typeof b === 'string' && a.length === b.length &&
  crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));

// Behind cloudflared every request reaches nginx from loopback, so X-Real-IP is
// 127.0.0.1 for everyone; then Cloudflare's client address is used. A request
// that didn't come through the tunnel can't pick its own address that way.
export function clientAddress(req) {
  const direct = req.headers['x-real-ip'] || req.socket.remoteAddress || '?';
  const cloudflare = req.headers['cf-connecting-ip'];
  return typeof cloudflare === 'string' && cloudflare && /^(?:127\.|::1$|::ffff:127\.)/.test(direct) ? cloudflare : direct;
}

/** Read exactly one value of a cookie; duplicates are treated as absent. */
export function readCookie(req, name) {
  const values = (req.headers.cookie || '').split(';').map(s => s.trim()).filter(s => s.startsWith(name + '='));
  return values.length === 1 ? values[0].slice(name.length + 1) : '';
}

export function createSignIn({ clientId, origin, central, cookie, authorizeURL = AUTHORIZE_URL,
  lifetime = 600000, capacity = 1000 }) {
  const callback = origin + '/auth/callback';
  const flows = new Map();
  const sweep = (now = Date.now()) => { for (const [id, flow] of flows) if (flow.expires <= now) flows.delete(id); };
  const flowCookie = (value, age) => `${cookie}=${value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=${age}`;
  return {
    callback,
    signOutURL: `${SIGN_OUT_URL}?client_id=${encodeURIComponent(clientId)}`,
    clearCookie: flowCookie('', 0),
    /** Begin a sign-in. ``silent`` asks Farm not to show a page (prompt=none). */
    start({ next = '/', silent = false } = {}) {
      sweep();
      if (flows.size >= capacity) throw new HttpError(503, 'busy', 'Please try again shortly.');
      const id = random(), state = random(), verifier = random();
      const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
      flows.set(id, { state, verifier, next, silent, expires: Date.now() + lifetime });
      const url = new URL(authorizeURL);
      url.search = new URLSearchParams({
        response_type: 'code', client_id: clientId, redirect_uri: callback, state,
        code_challenge: challenge, code_challenge_method: 'S256', ...(silent ? { prompt: 'none' } : {}),
      }).toString();
      return { location: url.href, cookie: flowCookie(id, Math.floor(lifetime / 1000)) };
    },
    /**
     * Finish at the callback. Returns {next, error} when Farm declined (for a
     * silent check: login_required or access_denied), else {next, tokens, user}
     * ready for the session vault. The flow is single use either way.
     */
    async finish(id, params) {
      sweep();
      const flow = TOKEN.test(id || '') ? flows.get(id) : undefined;
      if (flow) flows.delete(id);
      if (!flow || !same(params.get('state'), flow.state))
        throw new HttpError(400, 'signin_expired', 'This sign-in expired or was started in another tab. Please try again.');
      const error = params.get('error');
      if (error !== null)
        return { next: flow.next, silent: flow.silent,
          error: ['login_required', 'access_denied'].includes(error) ? error : 'signin_failed' };
      const code = params.get('code');
      if (!TOKEN.test(code || '')) throw new HttpError(400, 'signin_expired', 'This sign-in link is incomplete. Please try again.');
      const response = await central(EXCHANGE_URL, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ code, client_id: clientId, redirect_uri: callback, state: flow.state, code_verifier: flow.verifier }),
      });
      const payload = await response.json().catch(() => null);
      if (!response.ok)
        throw new HttpError(response.status === 403 ? 403 : response.status === 401 ? 401 : 502,
          response.status === 403 ? 'service_access_denied' : 'signin_failed', 'Farm did not complete the sign-in.');
      const data = payload?.data, session = data?.app_session, userId = data?.user_id ?? data?.id;
      if (typeof data?.access_token !== 'string' || !data.access_token ||
          typeof data.refresh_token !== 'string' || !data.refresh_token ||
          session?.client_id !== clientId || typeof session.id !== 'string' || !session.id ||
          !['string', 'number'].includes(typeof userId) || String(userId) === '')
        throw new HttpError(502, 'invalid_response', 'Farm did not confirm the session.');
      const tokens = { access_token: data.access_token, refresh_token: data.refresh_token,
        app_session: { id: session.id, client_id: session.client_id,
          ...(typeof session.expires_at === 'string' ? { expires_at: session.expires_at } : {}) } };
      return { next: flow.next, tokens, user: { id: String(userId), email: String(data.email ?? '') } };
    },
  };
}
