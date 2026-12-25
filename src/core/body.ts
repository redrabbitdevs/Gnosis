export class TooLong extends Error { name = 'TooLong'; }
/** Reads an answer, and stops as soon as it is longer than it should be. What it says about its own length is not trusted. */
export async function readText(res: Response, max = 20_000_000): Promise<string> {
  const reader = res.body?.getReader();
  if (!reader) return '';
  const parts: string[] = [];
  const text = new TextDecoder();
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > max) { reader.cancel().catch(() => {}); throw new TooLong('The answer was too long'); }
    parts.push(text.decode(value, { stream: true }));
  }
  parts.push(text.decode());
  return parts.join('');
}
