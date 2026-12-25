import { join } from 'node:path';
import { Store } from './store.ts';
import { Runner } from './runner.ts';
import { createApp } from './app.ts';
import { People } from './people.ts';

const root = join(import.meta.dirname, '../..');
const port = Number(process.env.PORT ?? 8080);
const host = process.env.HOST ?? '127.0.0.1';
const store = new Store(process.env.GNOSIS_DATA ?? join(root, 'data'));
const people = new People(store);
const runner = new Runner(store);
const tidy = () => { store.tidy(); people.tidy(); };
tidy();
setInterval(tidy, 24 * 3600_000).unref();
runner.add(store.waiting());

const server = createApp(store, runner, { web: join(root, 'dist'), people, url: process.env.GNOSIS_URL || undefined, hosts: (process.env.GNOSIS_HOSTS ?? '').split(',').map((h) => h.trim().toLowerCase()).filter(Boolean) });
server.listen(port, host, () => console.log(`Gnosis is running at http://localhost:${port}`));
for (const s of ['SIGINT', 'SIGTERM'] as const) process.on(s, () => { runner.close(); server.close(() => process.exit(0)); server.closeIdleConnections(); setTimeout(() => process.exit(0), 2000).unref(); });
