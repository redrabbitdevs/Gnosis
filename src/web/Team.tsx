import { useEffect, useState, type FormEvent } from 'react';
import type { Person, Role, SessionView, TeamView } from '../core/api.ts';
import { call, date, dateTime } from './data.ts';
import { useMe } from './me.ts';
import { SignIn } from './SignIn.tsx';
import { Drop, Failed, plural } from './ui.tsx';

const ROLES: Role[] = ['Admin', 'Member', 'Viewer'];
const CAN: [string, string, string, string][] = [
  ['Open and export collections shared with them', 'Yes', 'Yes', 'Yes'],
  ['Look up indicators', 'Yes', 'Yes', 'No'],
  ['Create and share collections', 'Yes', 'Yes', 'No'],
  ['Set a team verdict', 'Yes', 'Yes', 'No'],
  ['Add their own API keys', 'Yes', 'Yes', 'No'],
  ['Use shared API keys', 'Yes', 'Up to a daily number', 'No'],
  ['Add to the never look up list', 'Yes', 'Yes', 'No'],
  ['Remove from that list', 'Yes', 'No', 'No'],
  ['Change shared keys, people and settings', 'Yes', 'No', 'No'],
];

export function Team({ session, reload }: { session: SessionView; reload: () => void }) {
  const { on, me } = useMe();
  const [data, setData] = useState<TeamView | null>(null);
  const [setup, setSetup] = useState(false);
  const [form, setForm] = useState(false);
  const [link, setLink] = useState<{ who: string; url: string } | null>(null);
  const [asking, setAsking] = useState('');
  const [error, setError] = useState('');
  const [said, setSaid] = useState('');
  useEffect(() => { if (on) call<TeamView>('GET', 'people').then(setData, (e) => setError(e.message)); }, [on]);

  if (!on) return setup ? <SignIn session={session} first onDone={reload} onCancel={() => setSetup(false)} /> : (
    <>
      <div className="head"><div><h1>Team</h1><p className="lead">Right now anyone who can open Gnosis can use all of it.</p></div></div>
      <section className="panel stack" style={{ maxWidth: 640 }}>
        <h2>Turn on sign-in</h2>
        <p className="soft">Create the first account to invite people, give them roles and share collections with them. Using Gnosis alone on your own computer needs none of this.</p>
        <button type="button" className="btn cta" style={{ alignSelf: 'flex-start' }} onClick={() => setSetup(true)}>Create the first account</button>
      </section>
    </>
  );
  if (!data) return <><h1>Team</h1>{error ? <Failed text={error} /> : <p role="status">Loading</p>}</>;
  const act = (method: string, path: string, body: unknown, done: string) => call<TeamView>(method, 'people/' + path, body).then((d) => { setData(d); setError(''); setSaid(done); setAsking(''); }, (e) => { setError(e.message); setSaid(''); setAsking(''); });
  const makeLink = async (path: string, body: unknown, who: string) => {
    try { const { token } = await call<{ token: string }>('POST', 'people/' + path, body); setLink({ who, url: `${location.origin}/#/join/${token}` }); setForm(false); setError(''); setSaid(''); setData(await call('GET', 'people')); } catch (e) { setError((e as Error).message); }
  };
  function invite(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const f = Object.fromEntries(new FormData(e.currentTarget));
    makeLink('invites', f, String(f.email));
  }
  function save(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    act('PUT', 'settings', { cap: Number(f.get('cap')), issuer: f.get('issuer'), clientId: f.get('clientId'), clientSecret: f.get('clientSecret'), only: f.has('only') }, 'Settings saved.').then(reload);
  }
  const s = data.settings;
  const how = (p: Person) => [p.password && (s.only ? '' : 'Password'), p.sso && 'Company sign-in'].filter(Boolean).join(' and ') || (p.password ? 'Emergency password' : 'Needs a new link');
  return (
    <>
      <div className="head"><div><h1>Team</h1><p className="soft">{plural(data.people.length, 'person', 'people')}</p></div>
        <button type="button" className="btn cta" aria-expanded={form} onClick={() => { setForm(!form); setLink(null); }}>Invite someone</button></div>
      {!data.secure && <p className="note"><span>This address is not encrypted, so passwords can be read on the network. Put Gnosis behind https and set GNOSIS_URL before inviting people.</span></p>}
      {error && <Failed text={error} />}
      {form && <form className="target stack" aria-label="Invite someone" onSubmit={invite}>
        <div className="row" style={{ alignItems: 'flex-end', gap: 16 }}>
          <label className="field" style={{ flex: '2 1 260px' }}>Email<input name="email" type="email" required className="input" autoComplete="off" autoFocus /></label>
          <label className="field" style={{ flex: '1 1 160px' }}>Role<select name="role" className="input" defaultValue="Member">{ROLES.map((r) => <option key={r}>{r}</option>)}</select></label>
          <span className="row"><button className="btn cta">Create invite link</button><button type="button" className="btn" onClick={() => setForm(false)}>Cancel</button></span>
        </div>
      </form>}
      {link && <section className="target stack" aria-label="Link ready"><p role="status">Link ready for {link.who}. It works once, for 7 days, and is shown only now. Send it privately.</p>
        <div className="row"><input className="input mono" readOnly aria-label="Link" value={link.url} style={{ flex: '1 1 300px' }} onFocus={(e) => e.target.select()} /><button type="button" className="btn" onClick={() => navigator.clipboard.writeText(link.url).then(() => setSaid('Copied.'), () => setSaid('Select the link and copy it.'))}>Copy</button><button type="button" className="btn" onClick={() => setLink(null)}>Close</button></div></section>}
      <p role="status">{said}</p>
      <div className="panel tpanel">
        <table role="table">
          <thead role="rowgroup"><tr role="row">{[['Name', 27], ['Role', 17], ['Signs in with', 19], ['Shared lookups today', 17], ['Access', 20]].map(([h, w]) => <th key={h} role="columnheader" scope="col" style={{ width: w + '%' }}>{h}</th>)}</tr></thead>
          <tbody role="rowgroup">{data.people.map((p) => (
            <tr role="row" key={p.id}>
              <th role="rowheader" scope="row"><span style={{ display: 'block', fontWeight: 600 }}>{p.name}{p.id === me?.id && ' (you)'}</span><span className="tiny mute">{p.email}</span></th>
              <td role="cell" data-label="Role"><select className="input" aria-label={'Role of ' + p.name} value={p.role} onChange={(e) => act('PUT', 'people/' + p.id, { role: e.target.value }, `${p.name} is now ${e.target.value === 'Admin' ? 'an' : 'a'} ${e.target.value.toLowerCase()}.`).then(() => { if (p.id === me?.id) reload(); })}>{ROLES.map((r) => <option key={r}>{r}</option>)}</select></td>
              <td role="cell" data-label="Signs in with">{how(p)}</td>
              <td role="cell" data-label="Shared lookups today">{p.role === 'Viewer' ? <span className="mute">Cannot look up</span> : p.role === 'Admin' ? `${p.used}, no limit` : `${p.used} of ${s.cap}`}</td>
              <td role="cell" data-label="Access">{asking === p.id
                ? <span className="stack" style={{ gap: 4 }}><span className="small">Sign them out for good? Their collections become yours.</span><span className="row" style={{ gap: '0 20px' }}><button type="button" className="link small" onClick={() => act('DELETE', 'people/' + p.id, undefined, `${p.name} was removed.`)}>Remove</button><button type="button" className="link small quiet" onClick={() => setAsking('')}>Keep</button></span></span>
                : <span className="row" style={{ gap: '0 20px' }}><button type="button" className="link small" aria-label={'New link for ' + p.name} onClick={() => makeLink(`people/${p.id}/link`, {}, p.name)}>New link</button>{p.id !== me?.id && <button type="button" className="link small quiet" aria-label={'Remove ' + p.name} onClick={() => setAsking(p.id)}>Remove</button>}</span>}</td>
            </tr>
          ))}</tbody>
        </table>
      </div>
      {data.invites.length > 0 && <section className="panel stack"><h2>Links not used yet</h2><ul className="found">{data.invites.map((i) => <li key={i.id}><span className="what"><span>{i.email}</span><span className="small soft">{i.again ? 'New sign-in link' : i.role}, made {date(i.at)}</span></span><button type="button" className="link quiet" style={{ marginRight: 0 }} aria-label={'Cancel the link for ' + i.email} onClick={() => act('DELETE', 'invites/' + i.id, undefined, 'Link cancelled.')}>Cancel</button></li>)}</ul></section>}
      <form className="panel stack" onSubmit={save} key={s.issuer + s.only + s.cap}>
        <h2>Sign-in and limits</h2>
        <label className="field" style={{ maxWidth: 420 }}>Shared-key lookups a day for each member<input name="cap" type="number" min={1} required className="input" defaultValue={s.cap} /></label>
        <p className="small soft">Stops one large batch from using up the day for everyone. Lookups with their own key do not count.</p>
        <fieldset className="stack" style={{ gap: 12 }}><legend className="legend">Company sign-in (optional)</legend>
          <p className="small soft">Works with any provider that supports OpenID Connect, such as Microsoft Entra ID, Okta or Google. Give it this return address: <span className="mono" style={{ overflowWrap: 'anywhere' }}>{data.callback}</span></p>
          <div className="row" style={{ alignItems: 'flex-end', gap: 16 }}>
            <label className="field" style={{ flex: '2 1 260px' }}>Provider address<input name="issuer" type="url" className="input" defaultValue={s.issuer} placeholder="https://" autoComplete="off" /></label>
            <label className="field" style={{ flex: '1 1 200px' }}>Client ID<input name="clientId" className="input" defaultValue={s.clientId} autoComplete="off" /></label>
            <label className="field" style={{ flex: '1 1 200px' }}>{s.hasSecret ? 'New client secret (empty keeps the current one)' : 'Client secret'}<input name="clientSecret" type="password" className="input" autoComplete="off" /></label>
          </div>
          <label className="tick"><input type="checkbox" name="only" defaultChecked={s.only} /><span>Turn off passwords for everyone but me<small>You stay the emergency admin, in case company sign-in breaks. Others need a new link if they have not connected it.</small></span></label>
        </fieldset>
        <button className="btn" style={{ alignSelf: 'flex-start' }}>Save settings</button>
      </form>
      <div className="drops">
        <Drop title="What each role can do" n={plural(ROLES.length, 'role')}>
          <table role="table" className="plain"><thead role="rowgroup"><tr role="row">{['Action', ...ROLES].map((h) => <th key={h} role="columnheader" scope="col">{h}</th>)}</tr></thead>
            <tbody role="rowgroup">{CAN.map(([what, ...who]) => <tr role="row" key={what}><th role="rowheader" scope="row">{what}</th>{who.map((w, i) => <td role="cell" key={ROLES[i]} data-label={ROLES[i]} className={w === 'No' ? 'mute' : ''}>{w}</td>)}</tr>)}</tbody></table>
        </Drop>
        <Drop title="Activity" n="Last year">
          <p className="small soft" style={{ marginBottom: 12 }}>Keys, passwords and looked up indicators are never written here.</p>
          <ul className="scan">{data.activity.map((a) => <li key={a.id}><span>{a.who || 'Someone'}: {a.what}</span><span className="mute small">{dateTime(a.at)}</span></li>)}</ul>
        </Drop>
      </div>
    </>
  );
}
