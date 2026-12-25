/** Reads the text of a report in the browser. The file itself is never uploaded, run or kept. */
export const MAX_FILE = 20 * 1024 * 1024;
const MAX_PAGES = 500;
const MAX_XML = 50 * 1024 * 1024;

export async function readFile(file: File): Promise<string> {
  if (file.size > MAX_FILE) throw new Error('That file is larger than 20 MB.');
  const kind = file.name.toLowerCase().match(/\.([a-z0-9]+)$/)?.[1] ?? '';
  const data = new Uint8Array(await file.arrayBuffer());
  let text: string;
  if (kind === 'pdf') text = await pdf(data);
  else if (kind === 'docx' || kind === 'docm') text = await word(data);
  else if (kind === 'eml') text = await email(data);
  else if (kind === 'html' || kind === 'htm') text = html(decode(data));
  else if (kind === 'doc') throw new Error('That is an old Word file. Save it as .docx or PDF first.');
  else if (kind === 'msg') throw new Error('Outlook .msg files cannot be read. Save the email as .eml, or paste its text.');
  else if (['txt', 'md', 'csv', 'log', 'json', 'xml'].includes(kind)) text = decode(data);
  else throw new Error('Choose a PDF, Word, email, web page or text file.');
  if (!text.trim()) throw new Error(kind === 'pdf' ? 'This PDF has no text in it. It may be a scan, which cannot be read.' : 'There is no text in that file.');
  return text;
}

function decode(b: Uint8Array): string {
  const kind = b[0] === 0xff && b[1] === 0xfe ? 'utf-16le' : b[0] === 0xfe && b[1] === 0xff ? 'utf-16be' : 'utf-8';
  return new TextDecoder(kind).decode(b);
}

/** Parsed as a document that loads nothing and runs nothing. Links are listed, because their text can lie. */
function html(source: string): string {
  const doc = new DOMParser().parseFromString(source, 'text/html');
  doc.querySelectorAll('script, style, noscript, template').forEach((e) => e.remove());
  doc.querySelectorAll('br, p, div, tr, td, th, li, h1, h2, h3, h4, h5, h6, pre, table').forEach((e) => e.after('\n'));
  const links = [...doc.querySelectorAll('a[href], form[action]')].map((e) => e.getAttribute('href') ?? e.getAttribute('action') ?? '').filter((u) => /^https?:/i.test(u));
  return [doc.body.textContent ?? '', ...new Set(links)].join('\n').replace(/[ \t]*\n\s*\n\s*/g, '\n\n').trim();
}

async function email(data: Uint8Array): Promise<string> {
  const { default: PostalMime } = await import('postal-mime');
  const m = await PostalMime.parse(data, { maxNestingDepth: 30 }).catch(() => { throw new Error('That email could not be read.'); });
  const show = ['from', 'reply-to', 'return-path', 'subject', 'received', 'x-originating-ip'];
  const head = m.headers.filter((h) => show.includes(h.key)).map((h) => `${h.key}: ${h.value}`);
  const files = m.attachments.filter((a) => a.filename).map((a) => 'Attachment: ' + a.filename);
  return [...head, '', m.text ?? '', m.html ? html(m.html) : '', ...files].join('\n').trim();
}

async function word(data: Uint8Array): Promise<string> {
  const { unzipSync } = await import('fflate');
  let parts: Record<string, Uint8Array>;
  try {
    let size = 0;
    parts = unzipSync(data, { filter: (f) => /^word\/(document|footnotes|endnotes|comments|header\d*|footer\d*|_rels\/document)\.xml(\.rels)?$/.test(f.name) && (size += f.originalSize) < MAX_XML });
  } catch { throw new Error('That Word file could not be read. It may be damaged or have a password.'); }
  if (!parts['word/document.xml']) throw new Error('That Word file could not be read. It may be damaged or have a password.');
  return Object.entries(parts).map(([name, xml]) => {
    const doc = new DOMParser().parseFromString(decode(xml), 'application/xml');
    if (name.endsWith('.rels')) return [...doc.querySelectorAll('Relationship[TargetMode="External"]')].map((r) => r.getAttribute('Target') ?? '').filter((u) => /^https?:/i.test(u)).join('\n');
    return [...doc.getElementsByTagName('w:p')].map((p) => [...p.getElementsByTagName('*')].map((e) => e.tagName === 'w:t' ? e.textContent : e.tagName === 'w:tab' || e.tagName === 'w:br' ? ' ' : '').join('')).join('\n');
  }).join('\n').trim();
}

async function pdf(data: Uint8Array): Promise<string> {
  const [{ getDocument, GlobalWorkerOptions }, worker] = await Promise.all([import('pdfjs-dist'), import('pdfjs-dist/build/pdf.worker.min.mjs?url')]);
  GlobalWorkerOptions.workerSrc = worker.default;
  const task = getDocument({ data, disableFontFace: true, useSystemFonts: false, useWasm: false, enableXfa: false, verbosity: 0 });
  try {
    const doc = await task.promise;
    if (doc.numPages > MAX_PAGES) throw new Error(`That PDF has more than ${MAX_PAGES} pages. Split it first.`);
    const out: string[] = [];
    const links = new Set<string>();
    for (let n = 1; n <= doc.numPages; n++) {
      const page = await doc.getPage(n);
      const { items } = await page.getTextContent();
      out.push(items.map((i) => ('str' in i ? i.str + (i.hasEOL ? '\n' : '') : '')).join(''));
      for (const a of await page.getAnnotations()) if (/^https?:/i.test(a.url ?? '')) links.add(a.url);
      page.cleanup();
    }
    return joinHashes(out.join('\n')) + (links.size ? '\n' + [...links].join('\n') : '');
  } catch (e) {
    const name = (e as Error).name;
    throw name === 'PasswordException' ? new Error('That PDF has a password. Save a copy without it first.') : name === 'Error' ? e : new Error('That PDF could not be read. It may be damaged.');
  } finally { task.destroy(); }
}
/** A hash is often broken over two lines in a table. */
const joinHashes = (t: string) => t.replace(/\b([0-9a-f]{16,127})\n([0-9a-f]{4,127})\b/gi, (all, a: string, b: string) => ([32, 40, 64, 128].includes(a.length) ? all : [32, 40, 64, 128].includes(a.length + b.length) ? a + b : all));
