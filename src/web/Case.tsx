import { useState, type FormEvent } from 'react';
import { STATUSES, type CaseFile, type CollectionView } from '../core/api.ts';
import { dateTime } from './data.ts';
import { useMe } from './me.ts';
import { Drop, plural } from './ui.tsx';

type Act = (method: string, path: string, body?: unknown) => Promise<void>;
const quiet = () => {};
/** For a date field, which wants local time without a zone. */
const local = (t: number) => new Date(t - new Date(t).getTimezoneOffset() * 60_000).toISOString().slice(0, 16);

const Person = ({ file, value, label, onPick, name }: { file: CaseFile; value?: string; label: string; onPick?: (p: string) => void; name?: string }) => (
  <select className="input" name={name} aria-label={name ? undefined : label} {...(onPick ? { value, onChange: (e) => onPick(e.target.value) } : { defaultValue: value })}>
    <option value="">Nobody yet</option>{file.people.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
  </select>
);

export function Timeline({ data, file, act }: { data: CollectionView; file: CaseFile; act: Act }) {
  const [said, setSaid] = useState('');
  const [steps, setSteps] = useState(true);
  const { on } = useMe();
  const canEdit = data.access !== 'view';
  const list = steps ? file.timeline : file.timeline.filter((e) => e.kind === 'event');
  function add(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = e.currentTarget;
    const f = new FormData(form);
    act('POST', '/case/events', { text: f.get('text'), at: +new Date(String(f.get('at'))), link: f.get('link'), item: f.get('item') }).then(() => { form.reset(); setSaid('Added.'); }, () => setSaid(''));
  }
  function save(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    act('PUT', '/case', Object.fromEntries(new FormData(e.currentTarget))).then(() => setSaid('Saved.'), () => setSaid(''));
  }
  return (
    <div className="cols">
      <section className="panel stack list" aria-label="Timeline">
        <div className="between"><h2>Timeline</h2><label className="tick"><input type="checkbox" checked={steps} onChange={() => setSteps(!steps)} /><span>Show steps noted by Gnosis</span></label></div>
        {!list.length && <p className="soft">Nobody has added an event yet.</p>}
        <ol className="time">{list.map((e, i) => (
          <li key={e.id || i} className={e.kind}>
            <span className="small mute">{dateTime(e.at)}{e.by && `, ${e.by}`}</span>
            <span style={{ whiteSpace: 'pre-wrap' }}>{e.text}</span>
            {e.about && <span className="mono">{e.about}</span>}
            {e.link && <a className="small" style={{ overflowWrap: 'anywhere' }} href={e.link} target="_blank" rel="noopener noreferrer">{e.link}</a>}
            {e.kind === 'event' && canEdit && <button type="button" className="link quiet small" aria-label={'Remove event: ' + e.text.slice(0, 60)} onClick={() => act('DELETE', '/case/events/' + e.id).then(() => setSaid('Removed.'), quiet)}>Remove</button>}
          </li>
        ))}</ol>
      </section>
      <aside className="target detail" aria-label="Case details">
        {canEdit ? <>
          <form className="stack" onSubmit={add}>
            <h2 style={{ fontFamily: 'inherit', fontSize: 18 }}>Add an event</h2>
            <label className="field">What happened<textarea name="text" required className="short" maxLength={5000} /></label>
            <label className="field">When, in your time<input type="datetime-local" name="at" required className="input" defaultValue={local(Date.now())} /></label>
            <label className="field">Indicator (optional)<select name="item" className="input"><option value="">None</option>{data.items.map((i) => <option key={i.id} value={i.id}>{i.value.slice(0, 80)}</option>)}</select></label>
            <label className="field">Link to evidence (optional)<input name="link" type="url" className="input" maxLength={2000} autoComplete="off" /></label>
            <div className="row"><button className="btn cta">Add event</button><span role="status">{said}</span></div>
          </form>
          <div className="drops"><Drop title="Status and summary" n={file.status}>
            <form className="stack" onSubmit={save} key={file.status + file.lead + file.summary}>
              <label className="field">Status<select name="status" className="input" defaultValue={file.status}>{STATUSES.map((s) => <option key={s}>{s}</option>)}</select></label>
              {on && <label className="field">Lead<Person file={file} name="lead" label="Lead" value={file.lead} /></label>}
              <label className="field">Summary<textarea name="summary" className="short" maxLength={5000} defaultValue={file.summary} /></label>
              <p className="small soft">Reports start with the summary.</p>
              <div className="row"><button className="btn">Save</button></div>
            </form>
          </Drop></div>
        </> : <><h2 style={{ fontFamily: 'inherit', fontSize: 18 }}>Summary</h2><p style={{ whiteSpace: 'pre-wrap' }}>{file.summary || 'Nobody has written one yet.'}</p></>}
      </aside>
    </div>
  );
}

export function Tasks({ data, file, act }: { data: CollectionView; file: CaseFile; act: Act }) {
  const { on } = useMe();
  const canEdit = data.access !== 'view';
  const open = file.tasks.filter((t) => !t.done).length;
  function add(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = e.currentTarget;
    act('POST', '/case/tasks', Object.fromEntries(new FormData(form))).then(() => form.reset(), quiet);
  }
  return (
    <section className="panel stack" aria-label="Tasks">
      <div><h2>Tasks</h2><p role="status" className="soft">{!file.tasks.length ? 'No tasks yet.' : open ? `${plural(open, 'task')} open.` : 'All done.'}</p></div>
      {file.tasks.length > 0 && <ul className="found">{file.tasks.map((t) => (
        <li key={t.id}>
          <label className="tick" style={{ flex: '1 1 260px' }}><input type="checkbox" disabled={!canEdit} checked={!!t.done} onChange={() => { act('PUT', '/case/tasks/' + t.id, { person: t.person, done: !t.done }).catch(quiet); }} /><span className={t.done ? 'soft' : ''}>{t.text}{t.done && <small>Done {dateTime(t.done)}</small>}</span></label>
          {on && (canEdit && !t.done ? <span style={{ width: 200 }}><Person file={file} value={t.person} label={'Who does: ' + t.text} onPick={(person) => { act('PUT', '/case/tasks/' + t.id, { person, done: false }).catch(quiet); }} /></span> : <span className="small soft">{t.name}</span>)}
          {canEdit && <button type="button" className="link quiet small" aria-label={'Remove task: ' + t.text} onClick={() => { act('DELETE', '/case/tasks/' + t.id).catch(quiet); }}>Remove</button>}
        </li>
      ))}</ul>}
      {canEdit && <form className="row" style={{ alignItems: 'flex-end', gap: 16 }} onSubmit={add}>
        <label className="field" style={{ flex: '2 1 280px' }}>New task<input name="text" required maxLength={500} className="input" autoComplete="off" /></label>
        {on && <label className="field" style={{ flex: '1 1 180px' }}>For<Person file={file} name="person" label="For" /></label>}
        <button className="btn cta">Add task</button>
      </form>}
      {on && canEdit && file.people.length < 2 && <p className="small soft">Share this collection to give tasks to others.</p>}
    </section>
  );
}
