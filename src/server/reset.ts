import { join } from 'node:path';
import { Store } from './store.ts';
import { People } from './people.ts';

// for the person who runs the server, when nobody can sign in as an admin
const email = (process.argv[2] ?? '').trim().toLowerCase();
const people = new People(new Store(process.env.GNOSIS_DATA ?? join(import.meta.dirname, '../../data')));
const person = people.byEmail(email);
if (!person) {
  console.error(email ? `Nobody here uses ${email}.` : 'Say whose sign-in to reset: node src/server/reset.ts admin@example.com');
  process.exit(1);
}
// a link needs passwords to be on
people.set('only', '');
people.log(person.id, 'Made a new sign-in link on the server');
console.log(`${process.env.GNOSIS_URL ?? 'http://localhost:' + (process.env.PORT ?? 8080)}/#/join/${people.invite(person.email, person.role, person.id)}`);
