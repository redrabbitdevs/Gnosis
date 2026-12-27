import { useState } from 'react';
import type { Config } from '../core/api.ts';
import { call } from './data.ts';
import { Failed } from './ui.tsx';

export function Backup({ onConfig }: { onConfig: (c: Config) => void }) {
  const [error, setError] = useState('');
  const [said, setSaid] = useState('');
  const [sure, setSure] = useState<File | null>(null);
  async function save() {
    try {
      const a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob([await call<Uint8Array<ArrayBuffer>>('GET', 'backup')]));
      a.download = `gnosis-${new Date().toISOString().slice(0, 10)}.db`;
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 10_000);
      setSaid('Saved to your downloads.'); setError('');
    } catch (e) { setError((e as Error).message); }
  }
  async function restore(f: File) {
    setSure(null);
    try { onConfig(await call('PUT', 'backup', await f.arrayBuffer())); setSaid(`Restored ${f.name}.`); setError(''); } catch (e) { setError((e as Error).message); setSaid(''); }
  }
  return (
    <section className="panel stack">
      <div><h2>Backup</h2><p className="soft">Clearing your browser data deletes everything here. A backup also moves it to another browser. It holds your lookups, collections and never look up list, but no keys.</p></div>
      <div className="row" style={{ alignItems: 'flex-end', gap: 16 }}><button type="button" className="btn" onClick={save}>Download a backup</button>
        <label className="field">Restore a backup<input type="file" className="input file" accept=".db" onChange={(e) => { setSure(e.target.files?.[0] ?? null); e.target.value = ''; }} /></label></div>
      {sure && <div className="box between"><span>Replace everything here with {sure.name}?</span><span className="row"><button type="button" className="btn" onClick={() => restore(sure)}>Replace</button><button type="button" className="btn" onClick={() => setSure(null)}>Cancel</button></span></div>}
      {error && <Failed text={error} />}
      <p role="status" className="small soft">{said}</p>
    </section>
  );
}
