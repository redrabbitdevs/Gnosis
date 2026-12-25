import { useEffect, useState } from 'react';
import type { CollectionView, Role } from '../core/api.ts';
import { TLP } from '../core/tlp.ts';
import { call } from './data.ts';

type Way = 'edit' | 'view' | null;
/** Who can open a collection. Each change is saved right away. */
export function SharePanel({ data, set, onClose }: { data: CollectionView; set: (person: string, way: Way) => void; onClose: () => void }) {
  const [people, setPeople] = useState<{ id: string; name: string; role: Role }[]>([]);
  useEffect(() => { call<typeof people>('GET', 'team-names').then(setPeople, () => {}); }, []);
  const red = data.tlp === 'TLP:RED';
  const rows: { id: string; name: string; role: Role | ''; way: Way }[] = [
    ...(red ? [] : [{ id: '*', name: 'Everyone in the team', role: '' as const, way: (data.everyone ? data.everyone.edit ? 'edit' : 'view' : null) as Way }]),
    ...people.map((p) => { const s = data.shares.find((x) => x.person === p.id); return { ...p, way: (s ? s.edit && p.role !== 'Viewer' ? 'edit' : 'view' : null) as Way }; }),
  ];
  return (
    <section className="target stack" aria-label="Share">
      <div className="between"><h2>Share</h2><button type="button" className="btn" onClick={onClose}>Done</button></div>
      {data.tlp && <p className="small">{data.tlp}: {TLP[data.tlp].means}</p>}
      {red && <p className="small soft">TLP:RED can be shared with named people only.</p>}
      <ul className="found">{rows.map((r) => (
        <li key={r.id}><span className="what"><span>{r.name}</span>{r.role === 'Viewer' && <span className="small soft">Viewers can only read</span>}</span>
          <select className="input" style={{ width: 160 }} aria-label={'Access for ' + r.name} value={r.way ?? ''} onChange={(e) => set(r.id, (e.target.value || null) as Way)}><option value="">No access</option><option value="view">Can view</option>{r.role !== 'Viewer' && <option value="edit">Can edit</option>}</select></li>
      ))}</ul>
      {!people.length && <p className="soft">Nobody else is in the team yet. An admin can invite people on the Team page.</p>}
    </section>
  );
}
