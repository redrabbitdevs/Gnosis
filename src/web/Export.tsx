import { useEffect, useMemo, useState } from 'react';
import type { CaseFile, CollectionView, LookupView } from '../core/api.ts';
import { build, isBad, stixRows, type ExportRow, type Format } from '../core/export.ts';
import type { Tlp } from '../core/tlp.ts';
import { sourceName } from './answers.tsx';
import { call } from './data.ts';
import { Failed, LabelPicker, plural } from './ui.tsx';

const FORMATS: [Format, string, string, string][] = [
  ['text', 'Text', 'For an email, a ticket or a report', 'txt'],
  ['ticket', 'Incident ticket', 'What to block, evidence and timeline, in Markdown', 'md'],
  ['summary', 'Executive summary', 'One page without technical detail, in Markdown', 'md'],
  ['csv', 'CSV', 'For a spreadsheet', 'csv'],
  ['json', 'JSON', 'For a script or another tool', 'json'],
  ['stix', 'STIX 2.1', 'For a threat intelligence platform', 'stix.json'],
];
/** Written for people, so nothing in it should be clickable. */
const prose = (f: Format) => f === 'text' || f === 'ticket' || f === 'summary';
interface Loaded { title: string; tlp: Tlp | null; rows: ExportRow[]; waiting: number; file?: CaseFile | null }

const flags = (replies: { source: string; answer: { status: string; summary: string } | null }[]) =>
  replies.filter((r) => r.answer?.status === 'Flagged').map((r) => ({ source: sourceName(r.source), summary: r.answer!.summary }));
function fromCollection(c: CollectionView): Loaded {
  return { file: c.file, title: c.name, tlp: c.tlp, waiting: 0, rows: c.items.map((i) => {
    const { verdict, why, flagged, answered, replies, at } = i.records[0];
    const was = i.records.at(-1)!;
    return { id: i.id, type: i.type, value: i.value, verdict, why, flagged, answered, evidence: flags(replies), team: i.team, care: i.care.map((c) => c.name), note: i.note, tags: i.tags, saved: i.at, checked: at, changed: was.verdict !== verdict || was.flagged !== flagged };
  }) };
}
function fromLookup(l: LookupView): Loaded {
  const done = l.rows.filter((r) => r.replies.every((x) => x.answer));
  return { title: 'Lookup', tlp: l.tlp, waiting: l.rows.length - done.length, rows: done.map((r) => ({
    id: crypto.randomUUID(), type: r.type, value: r.value, verdict: r.verdict, why: r.why, flagged: r.flagged, answered: r.answered, evidence: flags(r.replies), team: r.team, care: r.care.map((c) => c.name), note: '', tags: [], saved: l.at,
    checked: Math.max(l.at, ...r.replies.map((x) => x.answer!.at)), changed: false,
  })) };
}

export function Export({ from, id }: { from: 'collection' | 'lookup'; id: string }) {
  const [data, setData] = useState<Loaded | null>(null);
  const [error, setError] = useState('');
  const [format, setFormat] = useState<Format>('text');
  const [scope, setScope] = useState<'all' | 'bad' | 'changed'>('all');
  const [evidence, setEvidence] = useState(true);
  const [notes, setNotes] = useState(true);
  const [defang, setDefang] = useState(true);
  const [tlp, setTlp] = useState<Tlp | null>(null);
  const [ok, setOk] = useState(false);
  const [said, setSaid] = useState('');
  useEffect(() => {
    (from === 'collection' ? call<CollectionView>('GET', 'collections/' + id).then(fromCollection) : call<LookupView>('GET', 'lookups/' + id).then(fromLookup))
      .then((d) => { setData(d); setTlp(d.tlp); }, (e) => setError(e.message));
  }, [from, id]);
  const all = data?.rows ?? [];
  const scopes = { all, bad: all.filter(isBad), changed: all.filter((r) => r.changed) };
  const rows = scopes[scope];
  const stix = format === 'stix';
  const out = useMemo(() => data ? build(format, rows, { title: data.title, tlp, evidence, notes, defang: defang && !stix, file: data.file, now: Date.now() }) : '', [data, format, scope, evidence, notes, defang, tlp]);
  useEffect(() => setSaid(''), [out]);

  const back = <a href={from === 'collection' ? '#/collection/' + id : '#/lookup/' + id} className="small" style={{ alignSelf: 'flex-start' }}>Back to the {from === 'collection' ? 'collection' : 'results'}</a>;
  if (!data) return <>{back}<h1>Export</h1>{error ? <Failed text={error} /> : <p role="status">Loading</p>}</>;
  const file = `${data.title.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, '-').replace(/^-|-$/g, '') || 'gnosis'}-${new Date().toISOString().slice(0, 10)}.${FORMATS.find(([f]) => f === format)![3]}`;
  const listed = stixRows(rows).length;
  const ready = (tlp !== 'TLP:RED' || ok) && rows.length > 0 && (!stix || listed > 0);
  const hint = stix ? `${plural(listed, 'indicator')} in the file. Importing tools may block whatever is listed, so only malicious, exploited, suspicious and team-confirmed ones are included. Team false positives are left out.`
    : defang && !prose(format) ? 'Indicators are defanged. Turn that off if another tool will read this file.'
    : !defang && prose(format) ? 'Links and addresses are live. Anyone reading this could click them.' : 'Nothing is sent anywhere. The file is made in your browser.';
  const pick = (f: Format) => { setFormat(f); setDefang(prose(f)); };
  async function copy() { try { await navigator.clipboard.writeText(out); setSaid('Copied.'); } catch { setSaid('Copying is blocked here. Select the text in the preview instead.'); } }
  function download() {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([out], { type: 'application/octet-stream' }));
    a.download = file; a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 10_000);
    setSaid('Saved as ' + file + '.');
  }
  return (
    <>
      <div className="head"><div>{back}<h1>Export</h1><p className="soft">{data.title}, {plural(all.length, 'indicator')}.{data.waiting > 0 && ` ${data.waiting} still waiting for an answer, so not included.`}</p></div></div>
      <div className="cols">
        <section className="target stack" aria-label="Export options" style={{ flex: '1 1 360px', alignSelf: 'flex-start' }}>
          <fieldset><legend className="legend">Format</legend>{FORMATS.map(([f, name, sub]) => <label className="tick" key={f}><input type="radio" name="format" checked={format === f} onChange={() => pick(f)} /><span>{name}<small>{sub}</small></span></label>)}</fieldset>
          <fieldset><legend className="legend">Indicators</legend>{([['all', 'All'], ['bad', 'Malicious, exploited and suspicious only'], ...(from === 'collection' ? [['changed', 'Changed since saving']] : [])] as [typeof scope, string][]).map(([s, name]) => <label className="tick" key={s}><input type="radio" name="which" checked={scope === s} onChange={() => setScope(s)} /><span>{name}<small>{plural(scopes[s].length, 'indicator')}</small></span></label>)}</fieldset>
          <fieldset><legend className="legend">Include</legend>
            <label className="tick"><input type="checkbox" checked={evidence} onChange={() => setEvidence(!evidence)} /><span>Evidence<small>{stix ? 'Why each one got its verdict' : 'What each source that flags it found'}</small></span></label>
            {from === 'collection' && <label className="tick"><input type="checkbox" checked={notes} onChange={() => setNotes(!notes)} /><span>{stix ? 'Tags' : 'Notes and tags'}<small>{stix ? 'Notes are left out, so nothing private is shared' : 'Check them for anything private before sharing'}</small></span></label>}
            {!stix && <label className="tick"><input type="checkbox" checked={defang} onChange={() => setDefang(!defang)} /><span>Defang<small>Writes hxxp and [.] so nothing is clickable</small></span></label>}
          </fieldset>
          <LabelPicker value={tlp} floor={data.tlp} onPick={(t) => { setTlp(t); setOk(false); }} />
          {data.tlp && <p className="small soft">An export can be stricter than {data.tlp}, but not looser.</p>}
        </section>
        <section className="panel stack" aria-label="Preview" style={{ flex: '2 1 480px' }}>
          <div className="between"><div><h2>Preview</h2><p className="small mute" style={{ overflowWrap: 'anywhere' }}>{file}</p></div><div className="row"><button type="button" className="btn" disabled={!ready} onClick={copy}>Copy</button><button type="button" className="btn cta" disabled={!ready} onClick={download}>Download</button></div></div>
          {tlp === 'TLP:RED' && <label className="tick danger"><input type="checkbox" checked={ok} onChange={() => setOk(!ok)} /><span>This is TLP:RED. I am sending it only to the named people who may see it.</span></label>}
          <p className="box small">{hint}</p>
          <textarea readOnly aria-label="Preview of the export" className="out" value={out} spellCheck={false} />
          <p role="status">{said}</p>
        </section>
      </div>
    </>
  );
}
