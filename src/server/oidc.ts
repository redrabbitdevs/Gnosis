import { readText } from '../core/body.ts';
import { createHash, createPublicKey, randomBytes, verify } from 'node:crypto';

/** Sign-in with a company account, through any provider that supports OpenID Connect. Uses the code flow with PKCE. */
export interface Provider { issuer: string; clientId: string; secret: string }
export interface Flow { join?: string; person?: string }
interface Started extends Flow { verifier: string; nonce: string; at: number; back: string }

const random = () => randomBytes(32).toString('base64url');
export class SsoError extends Error {}
const trouble = (m: string): never => { throw new SsoError(m); };

export function issuerProblem(v: string): string {
  const u = URL.parse(v);
  if (!u || u.search || u.hash || u.username) return 'Enter the provider address, such as https://login.example.com.';
  return u.protocol === 'https:' || (u.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(u.hostname)) ? '' : 'The provider address must start with https.';
}

export class Oidc {
  private flows = new Map<string, Started>();
  private http: typeof fetch;
  constructor(http: typeof fetch = fetch) { this.http = http; }

  private async json(url: string, init: RequestInit = {}): Promise<any> {
    if (issuerProblem(url.split('?')[0])) trouble('Your company sign-in gave an address that is not safe to use.');
    let r: Response;
    try { r = await this.http(url, { ...init, redirect: 'error', signal: AbortSignal.timeout(10_000) }); } catch { return trouble('Your company sign-in could not be reached.'); }
    const body = await readText(r, 1_000_000).then(JSON.parse).catch(() => null);
    if (!r.ok || !body) trouble(`Your company sign-in refused the request${body?.error ? ` (${String(body.error).slice(0, 60)})` : ''}. An admin can check the settings.`);
    return body;
  }
  /** Reads the provider's own description, which also checks that the address is right. */
  async discover(issuer: string): Promise<{ authorization_endpoint: string; token_endpoint: string; jwks_uri: string; issuer: string }> {
    const d = await this.json(issuer.replace(/\/$/, '') + '/.well-known/openid-configuration');
    if (typeof d.issuer !== 'string' || d.issuer.replace(/\/$/, '') !== issuer.replace(/\/$/, '')) trouble('The provider names itself differently. Copy its address exactly.');
    for (const k of ['authorization_endpoint', 'token_endpoint', 'jwks_uri']) if (typeof d[k] !== 'string' || issuerProblem(d[k].split('?')[0])) trouble('That address does not describe a sign-in provider.');
    return d;
  }
  async start(p: Provider, back: string, flow: Flow): Promise<{ url: string; state: string }> {
    const d = await this.discover(p.issuer);
    const now = Date.now();
    for (const [k, f] of this.flows) if (f.at < now - 600_000 || this.flows.size > 1000) this.flows.delete(k);
    const state = random();
    const f: Started = { ...flow, verifier: random(), nonce: random(), at: now, back };
    this.flows.set(state, f);
    const u = new URL(d.authorization_endpoint);
    for (const [k, v] of Object.entries({
      response_type: 'code', client_id: p.clientId, redirect_uri: back, scope: 'openid profile email', state, nonce: f.nonce,
      code_challenge: createHash('sha256').update(f.verifier).digest('base64url'), code_challenge_method: 'S256',
    })) u.searchParams.set(k, v);
    return { url: u.href, state };
  }
  /** Returns who signed in. The id is the provider plus its own fixed id, never the email address, which can change hands. */
  async finish(p: Provider, params: URLSearchParams, cookie: string | undefined): Promise<Flow & { sso: string; name: string }> {
    const state = params.get('state') ?? '';
    const f = this.flows.get(state);
    this.flows.delete(state);
    if (!f || cookie !== state || f.at < Date.now() - 600_000) return trouble('That sign-in took too long or was started elsewhere. Try again.');
    if (params.get('error') || !params.get('code')) trouble('Your company sign-in was cancelled or refused.');
    const d = await this.discover(p.issuer);
    const body = new URLSearchParams({ grant_type: 'authorization_code', code: params.get('code')!, redirect_uri: f.back, code_verifier: f.verifier });
    const enc = (s: string) => encodeURIComponent(s).replace(/%20/g, '+');
    const t = await this.json(d.token_endpoint, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json', ...(p.secret ? { Authorization: 'Basic ' + Buffer.from(enc(p.clientId) + ':' + enc(p.secret)).toString('base64') } : {}) }, body: p.secret ? body : new URLSearchParams([...body, ['client_id', p.clientId]]) });
    const c = await this.read(t.id_token, d.jwks_uri);
    const now = Date.now() / 1000;
    const aud = Array.isArray(c.aud) ? c.aud : [c.aud];
    if (c.iss !== d.issuer || !aud.includes(p.clientId) || (aud.length > 1 && c.azp !== p.clientId) || !(c.exp > now - 60) || c.nonce !== f.nonce || typeof c.sub !== 'string' || !c.sub) trouble('Your company sign-in sent an answer that does not add up. Try again.');
    return { join: f.join, person: f.person, sso: `${c.iss} ${c.sub}`, name: typeof c.name === 'string' ? c.name.trim().slice(0, 100) : '' };
  }
  private async read(jwt: unknown, jwks: string): Promise<any> {
    const bad = () => trouble('Your company sign-in sent an answer that could not be verified.');
    const [h, b, s, more] = typeof jwt === 'string' ? jwt.split('.') : [];
    if (!s || more !== undefined) return bad();
    try {
      const head = JSON.parse(Buffer.from(h, 'base64url').toString());
      const alg: Record<string, [string, object]> = { RS256: ['RSA', {}], ES256: ['EC', { dsaEncoding: 'ieee-p1363' }], PS256: ['RSA', { padding: 6, saltLength: 32 }] };
      if (!Object.hasOwn(alg, head.alg)) return bad();
      const [kty, opts] = alg[head.alg];
      const keys = ((await this.json(jwks)).keys as any[]).filter((k) => k.kty === kty && (k.use ?? 'sig') === 'sig' && (!head.kid || k.kid === head.kid));
      if (!keys.some((k) => verify('sha256', Buffer.from(h + '.' + b), { key: createPublicKey({ key: k, format: 'jwk' }), ...opts }, Buffer.from(s, 'base64url')))) return bad();
      return JSON.parse(Buffer.from(b, 'base64url').toString());
    } catch (e) { if (e instanceof SsoError) throw e; return bad(); }
  }
}
