import { DatabaseSync } from 'node:sqlite';
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { Records } from './records.ts';

export type { Owner, Task } from './records.ts';

/** The records in a database file, with secrets kept in AES-256-GCM. */
export class Store extends Records {
  declare db: DatabaseSync;
  constructor(dir: string, secret = process.env.GNOSIS_SECRET) {
    if (dir !== ':memory:') mkdirSync(dir, { recursive: true, mode: 0o700 });
    const master = secret ? Buffer.from(secret, 'base64') : dir === ':memory:' ? randomBytes(32) : keyFile(join(dir, 'secret.key'));
    if (master.length !== 32) throw new Error('GNOSIS_SECRET must be 32 bytes in base64. Make one with: openssl rand -base64 32');
    const db = new DatabaseSync(dir === ':memory:' ? dir : join(dir, 'gnosis.db'));
    db.exec('PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 3000;');
    super(db, {
      lock(text, place) {
        const iv = randomBytes(12);
        const c = createCipheriv('aes-256-gcm', master, iv).setAAD(Buffer.from(place));
        return Buffer.concat([iv, c.update(text, 'utf8'), c.final(), c.getAuthTag()]);
      },
      unlock(b, place) {
        const d = createDecipheriv('aes-256-gcm', master, b.subarray(0, 12)).setAAD(Buffer.from(place)).setAuthTag(b.subarray(-16));
        return d.update(b.subarray(12, -16), undefined, 'utf8') + d.final('utf8');
      },
    });
  }
}
function keyFile(path: string): Buffer {
  if (!existsSync(path)) writeFileSync(path, randomBytes(32).toString('base64'), { mode: 0o600, flag: 'wx' });
  return Buffer.from(readFileSync(path, 'utf8').trim(), 'base64');
}
