import { useEffect, useState } from 'react';
import type { CollectionRow, Config } from '../core/api.ts';
import { countLeft, MOST, readStix, type Import as Read } from '../core/stix.ts';
import { raises } from '../core/tlp.ts';
import { call } from './data.ts';
import { MAX_FILE } from './read.ts';
import { Drop, Failed, plural, Tag } from './ui.tsx';

/** Reads a STIX file in the browser and saves what is in it. */
export function Import({ config }: { config: Config }) {
  const [got, setGot] = useState<Read | null>(null);
  const [file, setFile] = useState('');
  const [mine, setMine] = useState<CollectionRow[]>([]);
  const [into, setInto] = useState('');
  const [name, setName] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  useEffect(() => { call<CollectionRow[]>('GET', 'collections').then((c) => setMine(c.filter((x) => x.access !== 'view')), () => {}); }, []);
  async function open(f: File | undefined) {
    if (!f) return;
    setError(''); setGot(null); setFile(f.name); setName(f.name.replace(/(\.stix)?\.json$/i, '').slice(0, 100));
    if (f.size > MAX_FILE) { setError('That file is larger than 20 MB.'); return; }
    try {
      const body = JSON.parse(await f.text());
      if (!Array.isArray(body?.objects)) throw 0;
      setGot(readStix(body, { hold: config.hold.map((h) => h.value) }));
    } catch { setError('This is not a STIX 2 file. Choose a JSON file that holds a bundle.'); }
  }
  async function save() {
    setBusy(true); setError('');
    try {
      const id = into || (await call<{ id: string }>('POST', 'collections', { name, tlp: got!.tlp })).id;
      setInto(id); // a second try goes into the same one
      await call('POST', `collections/${id}/import`, { from: file, tlp: got!.tlp, items: got!.items });
      location.hash = '#/collection/' + id;
    } catch (e) { setError((e as Error).message); setBusy(false); }
  }
  const n = got?.items.length ?? 0;
  const left = got ? countLeft(got.left) : 0;
  const to = mine.find((c) => c.id === into);
  return (
    <>
      <div className="head"><div><a href="#/saved" className="small" style={{ alignSelf: 'flex-start' }}>Back to Saved</a><h1>Import a STIX file</h1><p className="lead">Saves the indicators another platform listed. Nobody is asked about them until you check the collection.</p></div></div>
      <div className="cols">
        <section className="target stack" aria-label="File" style={{ flex: '1 1 360px', alignSelf: 'flex-start' }}>
          <label className="field">STIX 2.0 or 2.1 file<input type="file" className="input file" accept=".json,.stix" onChange={(e) => { open(e.target.files?.[0]); e.target.value = ''; }} /></label>
          <p role="status" className="small soft" style={{ overflowWrap: 'anywhere' }}>{file || 'Up to 20 MB. It is read in your browser.'}</p>
          {error && <Failed text={error} />}
          {n > 0 && <><label className="field">Save into<select className="input" value={into} onChange={(e) => setInto(e.target.value)}><option value="">A new collection</option>{into && !to && <option value={into}>{name}</option>}{mine.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}</select></label>
            {!into && <label className="field">Name<input className="input" maxLength={100} value={name} onChange={(e) => setName(e.target.value)} /></label>}
            {to && raises(got!.tlp, to.tlp) && <p className="small soft">The label of this collection becomes {got!.tlp}.</p>}
            <button type="button" className="btn cta big" disabled={busy || n > MOST || (!into && !name.trim())} onClick={save}>{busy ? 'Saving' : `Save ${plural(n, 'indicator')}`}</button></>}
        </section>
        <section className="panel stack" aria-label="Found indicators" style={{ flex: '2 1 480px', alignSelf: 'flex-start' }}>
          <h2 aria-live="polite">{got ? n ? `${plural(n, 'indicator')} found` : 'No indicators found' : 'Nothing to read yet'}</h2>
          {n > MOST && <Failed text={`Import up to ${MOST.toLocaleString('en-US')} at a time. Split the file first.`} />}
          {got?.tlp && <div className="row"><Tag tlp={got.tlp} /><span className="small soft">The strictest label in the file. The collection gets it.</span></div>}
          {n > 0 && <ul className="found">{got!.items.slice(0, 200).map((i) => <li key={i.type + i.value}><span className="what"><span className="between" style={{ gap: '2px 12px' }}><span className="mono">{i.value}</span><span className="tiny mute">{i.type}</span></span>{i.about && <span className="small mute">{i.about}</span>}</span></li>)}</ul>}
          {n > 200 && <p className="small soft">And {n - 200} more.</p>}
          {left > 0 && <Drop title="Left out" n={String(left)}><ul className="small">{([['expired', 'Past their end date'], ['complex', 'Patterns with several conditions, or not in STIX form'], ['held', 'Internal addresses, private links, and anything on your never look up list'], ['unknown', 'Not a type Gnosis can look up']] as const).filter(([k]) => got!.left[k]).map(([k, t]) => <li key={k}>{t}: {got!.left[k]}</li>)}</ul></Drop>}
          {!!got?.gone.length && <p className="small soft">{plural(got.gone.length, 'indicator was', 'indicators were')} taken back by the sender, so left out.</p>}
        </section>
      </div>
    </>
  );
}
