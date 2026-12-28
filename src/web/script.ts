import { SourceError, type Http } from '../core/types.ts';

// How the Pages version reaches sources that refuse websites: the Gnosis script, which people install in their own
// browser, asks for it. The worker passes a question to the page, the page to the script, and the answer comes back.

export interface Question { n: number; method: string; url: string; headers: Record<string, string>; body?: string }
export interface Reply { n: number; error?: string; status?: number; headers?: string; text?: string }

/** Turns what the script sends back into the same kind of answer a server would get. */
export function answer({ error, status = 0, headers = '', text = '' }: Reply): Response {
  if (error || status < 200 || status > 599) throw new SourceError('down', error || 'Could not be reached');
  const h = new Headers();
  for (const line of headers.split(/\r?\n/)) {
    const at = line.indexOf(':');
    if (at > 0) try { h.append(line.slice(0, at).trim(), line.slice(at + 1).trim()); } catch { /* not a header browsers accept */ }
  }
  return new Response([204, 205, 304].includes(status) ? null : text, { status, headers: h });
}

/** The worker's side. `send` hands a question to the page. */
export function through(send: (q: Question) => void, patience = 20_000): { http: Http; got: (r: Reply) => void } {
  const waiting = new Map<number, (r: Reply) => void>();
  let count = 0;
  return {
    got: (r) => waiting.get(r.n)?.(r),
    http: async (url, init = {}) => {
      const n = ++count;
      const headers = Object.fromEntries(new Headers(init.headers));
      if (init.body instanceof URLSearchParams) headers['content-type'] ??= 'application/x-www-form-urlencoded;charset=UTF-8';
      let timer: ReturnType<typeof setTimeout>;
      try {
        return answer(await new Promise<Reply>((ok) => {
          waiting.set(n, ok);
          timer = setTimeout(() => ok({ n, error: 'Timed out' }), patience);
          send({ n, method: init.method ?? 'GET', url, headers, body: init.body == null ? undefined : String(init.body) });
        }));
      } finally { clearTimeout(timer!); waiting.delete(n); }
    },
  };
}
