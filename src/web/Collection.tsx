import { useEffect, useRef, useState, type FormEvent } from 'react';
import type { CollectionView, SavedItem, VerdictRecord } from '../core/api.ts';
import { loosens, type Tlp } from '../core/tlp.ts';
import { WatchPanel } from './WatchPanel.tsx';
import { CareNote, sourceName, SourceAnswer, TeamDrop } from './answers.tsx';
import { call, date, dateTime, PAGES } from './data.ts';
import { Tasks, Timeline } from './Case.tsx';
import { useMe } from './me.ts';
import { SendPanel } from './SendPanel.tsx';
import { SharePanel } from './SharePanel.tsx';
import { Drop, Failed, LabelPicker, Pill, plural, Tag } from './ui.tsx';

const latest = (i: SavedItem) => i.records[0];
const first = (i: SavedItem) => i.records.at(-1)!;
const list = (l: string[]) => (l.length < 2 ? l.join('') : l.slice(0, -1).join(', ') + ' and ' + l.at(-1));

/** What is different since saving, in one line. A source that went silent is named, so it is not mistaken for news. */
function change(i: SavedItem): string {
  if (i.records.length < 2) return 'Not checked since';
  const was = first(i);
  const now = latest(i);
  const silent = now.replies.filter((r) => r.answer.status === 'No answer' && was.replies.some((w) => w.source === r.source && w.answer.status !== 'No answer')).map((r) => sourceName(r.source));
  const gap = silent.length ? ` ${list(silent)} did not answer this time` : '';
  if (was.verdict !== now.verdict) return (now.top || now.verdict) + (gap && '.' + gap);
  if (was.flagged !== now.flagged) return `Flagged by ${plural(now.flagged, 'source')}, was ${was.flagged}` + (gap && '.' + gap);
  return gap.trim() || 'No change';
}
const moved = (i: SavedItem) => first(i).verdict !== latest(i).verdict || first(i).flagged !== latest(i).flagged;

export function Collection({ id }: { id: string }) {
  const [data, setData] = useState<CollectionView | null>(null);
  const [error, setError] = useState('');
  const [edit, setEdit] = useState(false);
  const [sending, setSending] = useState(false);
  const [sharing, setSharing] = useState(false);
  const [part, setPart] = useState<'items' | 'timeline' | 'tasks'>('items');
  const { on, admin } = useMe();
  const [only, setOnly] = useState(false);
  const [picked, setPicked] = useState('');
  const detail = useRef<HTMLElement>(null);
  const table = useRef<HTMLDivElement>(null);
  const load = () => call<CollectionView>('GET', 'collections/' + id).then((d) => { setData(d); setError(''); }, (e) => setError(e.message));
  const checking = data?.checking;
  useEffect(() => { load(); }, [id]);
  // each reply schedules the next one while a check is running
  useEffect(() => { if (!checking) return; const t = setTimeout(load, 1500); return () => clearTimeout(t); }, [data]);

  if (!data) return <><h1>Collection</h1>{error ? <Failed text={error} /> : <p role="status">Loading</p>}<p><a href="#/saved">All collections</a></p></>;
  const act = (method: string, path: string, body?: unknown) => call<CollectionView>(method, `collections/${id}${path}`, body).then((d) => { setData(d); setError(''); }, (e) => { setError(e.message); throw e; });
  const canEdit = data.access !== 'view';
  const changed = data.items.filter(moved);
  const rows = only ? changed : data.items;
  const item = rows.find((i) => i.id === picked) ?? rows[0];
  const pick = (x: string) => {
    setPicked(x);
    if (matchMedia('(max-width: 1320px)').matches) requestAnimationFrame(() => { detail.current?.focus(); detail.current?.scrollIntoView(); });
  };
  const n = data.items.length;
  const { file } = data;
  const todo = file?.tasks.filter((t) => !t.done).length ?? 0;
  return (
    <>
      <div className="head">
        <div>
          <a href="#/saved" className="small" style={{ alignSelf: 'flex-start' }}>All collections</a>
          <h1>{data.name}</h1>
          <Tag tlp={data.tlp} />
          {on && data.access !== 'owner' && <p className="small soft">Shared by {data.owner}. {canEdit ? 'You can edit it.' : 'You can view it.'}</p>}
          {file && <p className="small soft">Case, {file.status.toLowerCase()}{file.leadName && `, led by ${file.leadName}`}. Opened {date(file.opened)}{file.closed ? `, closed ${date(file.closed)}` : ''}.</p>}
          <p role="status" className="soft">{checking ? `Checking again. ${checking.total - checking.waiting} of ${plural(checking.total, 'answer')} in.` : n ? `${plural(n, 'indicator')}, ${changed.length ? changed.length + ' changed' : 'none changed'} since saving.` : 'Nothing in it yet. Look something up, then choose Save to collection.'}</p>
        </div>
        <div className="row">
          {n > 0 && canEdit && (checking
            ? <button type="button" className="btn" onClick={() => call('POST', `lookups/${checking.lookup}/stop`, {}).then(load, (e) => setError(e.message))}>Stop checking</button>
            : <button type="button" className="btn cta" onClick={() => act('POST', '/check', {}).catch(() => {})}>Check {n > 1 ? `all ${n}` : 'it'} again</button>)}
          {n > 0 && <a className="btn" href={'#/graph/' + id}>Connections</a>}
          {n > 0 && <a className="btn" href={'#/export/collection/' + id}>Export</a>}
          {n > 0 && !PAGES && canEdit && <button type="button" className="btn" aria-expanded={sending} onClick={() => setSending(!sending)}>Send</button>}
          {on && data.access === 'owner' && <button type="button" className="btn" aria-expanded={sharing} onClick={() => setSharing(!sharing)}>Share</button>}
          {canEdit && !file && <button type="button" className="btn" onClick={() => { act('PUT', '/case', { status: 'Open', lead: '', summary: '' }).then(() => setPart('timeline'), () => {}); }}>Open a case</button>}
          {canEdit && <button type="button" className="btn" aria-expanded={edit} onClick={() => setEdit(!edit)}>Name and label</button>}
        </div>
      </div>
      {error && <Failed text={error} />}
      {sharing && <SharePanel data={data} set={(person, way) => { act('PUT', '/share', { person, way }).catch(() => {}); }} onClose={() => setSharing(false)} />}
      {sending && <SendPanel key={String(data.tlp)} data={data} admin={admin} onClose={() => setSending(false)} />}
      {edit && <Edit data={data} onSave={(name, tlp) => act('PUT', '', { name, tlp }).then(() => setEdit(false), () => {})} onClose={() => setEdit(false)} onError={setError} />}
      {file && <div role="group" aria-label="Parts of the case" className="row">
        {([['items', 'Indicators', n], ['timeline', 'Timeline', file.timeline.length], ['tasks', 'Open tasks', todo]] as const).map(([p, name, k]) => <button type="button" key={p} className="chip" aria-pressed={part === p} onClick={() => setPart(p)}>{name}<b>{k}</b></button>)}
      </div>}
      {file && part === 'timeline' && <Timeline data={data} file={file} act={act} />}
      {file && part === 'tasks' && <Tasks data={data} file={file} act={act} />}
      {(!file || part === 'items') && <>
      {n > 0 && <WatchPanel key={JSON.stringify(data.watch)} data={data} set={(w) => { act('PUT', '/watch', w).catch(() => {}); }} />}
      {n > 0 && <div role="group" aria-label="Filter indicators" className="row">
        {([['All', false, n], ['Changed since saving', true, changed.length]] as const).map(([name, on, k]) => <button type="button" key={name} className="chip" aria-pressed={only === on} onClick={() => setOnly(on)}>{name}<b>{k}</b></button>)}
      </div>}
      {n > 0 && !rows.length && <p className="soft">Nothing has changed since saving.</p>}
      {item && <div className="cols">
        <div className="panel tpanel list" ref={table} tabIndex={-1} style={{ alignSelf: 'flex-start' }}>
          <table role="table">
            <thead role="rowgroup"><tr role="row">{[['Indicator', 34], ['When saved', 18], ['Latest check', 18], ['What changed', 30]].map(([h, w]) => <th key={h} role="columnheader" scope="col" style={{ width: w + '%' }}>{h}</th>)}</tr></thead>
            <tbody role="rowgroup">{rows.map((i) => (
              <tr role="row" key={i.id} className={i === item ? 'on' : ''}>
                <th role="rowheader" scope="row"><button type="button" className="pick" aria-pressed={i === item} onClick={() => pick(i.id)}>{i.value}</button></th>
                <td role="cell" data-label="When saved"><Pill v={first(i).verdict} /></td>
                <td role="cell" data-label="Latest check"><Pill v={latest(i).verdict} />{i.team && <span className="tiny" style={{ display: 'block', marginTop: 6 }}>Team: {i.team.verdict}</span>}</td>
                <td role="cell" data-label="What changed"><span className={moved(i) ? '' : 'mute'}>{change(i)}</span></td>
              </tr>
            ))}</tbody>
          </table>
        </div>
        <aside ref={detail} tabIndex={-1} className="target detail" aria-label="Selected indicator">
          <Detail key={item.id} id={id} red={data.tlp === 'TLP:RED'} canEdit={canEdit} item={item} now={data.now} reload={load} act={act} back={() => { table.current?.focus(); table.current?.scrollIntoView(); }} />
        </aside>
      </div>}
      </>}
    </>
  );
}

function Edit({ data, onSave, onClose, onError }: { data: CollectionView; onSave: (name: string, tlp: Tlp | null) => void; onClose: () => void; onError: (e: string) => void }) {
  const [tlp, setTlp] = useState(data.tlp);
  const [sure, setSure] = useState(false);
  const drop = () => call('DELETE', 'collections/' + data.id).then(() => { location.hash = '#/saved'; }, (e) => onError(e.message));
  return (
    <form className="target stack" aria-label="Name and label" onSubmit={(e) => { e.preventDefault(); onSave(String(new FormData(e.currentTarget).get('name')), tlp); }}>
      <h2>Name and label</h2>
      <label className="field" style={{ maxWidth: 420 }}>Name<input name="name" required maxLength={100} className="input" defaultValue={data.name} autoComplete="off" autoFocus /></label>
      <LabelPicker value={tlp} onPick={setTlp} floor={data.access === 'owner' ? undefined : data.tlp} />
      <p className="small soft">Every export carries the label. {data.access !== 'owner' ? 'Only the owner can loosen it.' : loosens(data.tlp, tlp) ? 'This lets more people see it, and is recorded below.' : ''}</p>
      {data.labels.length > 0 && <Drop title="Label changes" n={String(data.labels.length)}><ul className="small">{data.labels.map((l) => <li key={l.at}>{date(l.at)}{l.by && `, ${l.by}`}: {l.was ?? 'No label'} to {l.now ?? 'no label'}</li>)}</ul></Drop>}
      <div className="between">
        <div className="row"><button className="btn cta">Save</button><button type="button" className="btn" onClick={onClose}>Cancel</button></div>
        {data.access !== 'owner' ? null : sure ? <div className="row"><span className="small">Delete it, with every note and saved verdict?</span><button type="button" className="btn" onClick={drop}>Delete collection</button><button type="button" className="btn" onClick={() => setSure(false)}>Keep it</button></div>
          : <button type="button" className="link quiet" onClick={() => setSure(true)}>Delete this collection</button>}
      </div>
    </form>
  );
}

function Detail({ id, red, canEdit, item, now, reload, act, back }: { id: string; red: boolean; canEdit: boolean; item: SavedItem; now: number; reload: () => void; act: (method: string, path: string, body?: unknown) => Promise<void>; back: () => void }) {
  const [at, setAt] = useState(latest(item).id);
  const [said, setSaid] = useState('');
  const [sure, setSure] = useState(false);
  // a new check becomes the one on show
  useEffect(() => setAt(latest(item).id), [latest(item).id]);
  const rec = item.records.find((r) => r.id === at) ?? latest(item);
  function save(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    act('PUT', '/items/' + item.id, { note: f.get('note'), tags: String(f.get('tags')).split(',') }).then(() => setSaid('Saved.'), () => setSaid(''));
  }
  return (
    <>
      <button type="button" className="link back" onClick={back}>Back to the list</button>
      <div className="stack" style={{ gap: 12, alignItems: 'flex-start' }}>
        <span className="small mute">{item.type}</span>
        <h2>{item.value}</h2>
        <Pill v={latest(item).verdict} />
        <p className="soft">Saved {date(item.at)}</p>
        <CareNote care={item.care} />
      </div>
      <div className="drops">
        <Drop title="Verdicts on record" n={plural(item.records.length, 'record')} start>
          <div className="stack">
            <div role="group" aria-label="Choose a record" className="stack" style={{ gap: 8 }}>
              {item.records.map((r) => <button type="button" className="rec" key={r.id} aria-pressed={r === rec} onClick={() => setAt(r.id)}><span><span style={{ display: 'block' }}>{dateTime(r.at)}</span><span className="tiny mute">{r.kind === 'save' ? 'Saved' : 'Checked again'}{r.by && ' by ' + r.by}</span></span><Pill v={r.verdict} /></button>)}
            </div>
            <Record rec={rec} now={now} />
          </div>
        </Drop>
        {item.records.length > 1 && <Drop title="Then and now" n={moved(item) ? 'Changed' : 'No change'}><Compare was={first(item)} is={latest(item)} /></Drop>}
        <TeamDrop where={{ collection: id }} red={red} locked={red && !canEdit} ioc={item} team={item.team} onSaved={reload} />
        <Drop title="Note and tags" n={item.note || item.tags.length ? 'Added' : 'None'}>
          {!canEdit ? <><p style={{ whiteSpace: 'pre-wrap' }}>{item.note || 'No note.'}</p>{item.tags.length > 0 && <p className="small soft">Tags: {item.tags.join(', ')}</p>}</> : <form className="stack" style={{ gap: 12 }} onSubmit={save}>
            <label className="field">Note<textarea name="note" className="short" maxLength={5000} defaultValue={item.note} onChange={() => setSaid('')} /></label>
            <label className="field">Tags, separated by commas<input name="tags" className="input" defaultValue={item.tags.join(', ')} autoComplete="off" onChange={() => setSaid('')} /></label>
            <div className="row"><button className="btn">Save note</button><span role="status">{said}</span></div>
          </form>}
        </Drop>
      </div>
      {!canEdit ? null : sure ? <div className="stack" style={{ gap: 12 }}><p>Remove this indicator from the collection, with its note and saved verdicts?</p><div className="row"><button type="button" className="btn" onClick={() => act('DELETE', '/items/' + item.id).catch(() => {})}>Remove indicator</button><button type="button" className="btn" onClick={() => setSure(false)}>Keep it</button></div></div>
        : <button type="button" className="link quiet" style={{ alignSelf: 'flex-start' }} onClick={() => setSure(true)}>Remove from collection</button>}
    </>
  );
}

const Record = ({ rec, now }: { rec: VerdictRecord; now: number }) => (
  <div className="stack" style={{ gap: 12 }}>
    <p aria-live="polite">{rec.why}</p>
    <dl><dt>Count</dt><dd>{rec.flagged} of {rec.answered} flag it</dd><dt>Rule used</dt><dd>{rec.rule}</dd></dl>
    <ul>{rec.replies.map((r) => <SourceAnswer key={rec.id + r.source} source={r.source} answer={r.answer} verdict={rec.verdict} now={now} scanners={`records/${rec.id}?source=${encodeURIComponent(r.source)}`} />)}</ul>
  </div>
);

function Compare({ was, is }: { was: VerdictRecord; is: VerdictRecord }) {
  const sources = [...new Set([...is.replies, ...was.replies].map((r) => r.source))];
  const say = (r: VerdictRecord, s: string) => r.replies.find((x) => x.source === s)?.answer.summary ?? 'Not asked';
  return (
    <table role="table" className="plain">
      <thead role="rowgroup"><tr role="row">{['Source', 'When saved', 'Latest'].map((h) => <th key={h} role="columnheader" scope="col">{h}</th>)}</tr></thead>
      <tbody role="rowgroup">{sources.map((s) => <tr role="row" key={s}><th role="rowheader" scope="row">{sourceName(s)}</th><td role="cell" data-label="When saved">{say(was, s)}</td><td role="cell" data-label="Latest">{say(is, s)}{say(was, s) !== say(is, s) && <span className="tiny" style={{ display: 'block', color: 'var(--care)' }}>Changed</span>}</td></tr>)}</tbody>
    </table>
  );
}
