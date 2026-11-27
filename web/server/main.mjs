import fs from 'node:fs';
import { createSessions } from './sessions.mjs';
import { createApp } from './app.mjs';
import { createCentralFetch } from './central-fetch.mjs';
import { authorityOrigin } from './authority-fetch.mjs';
import { createSignIn } from '@noiseflood/auth/app-signin';

try { authorityOrigin(); }
catch (error) {
  console.error(error.message);
  process.exit(78);
}

let sessions, signIn;
try {
  // The live release's secrets live beside it, not in a checkout (see docs/deployment.md).
  const secrets = process.env.TRACKER_SECRETS_DIR || '/opt/farm/tracker/shared/secrets';
  const credential = fs.readFileSync(`${secrets}/tracker-web.token`, 'utf8').trim();
  const key = fs.readFileSync(`${secrets}/tracker-web-vault.key`, 'utf8').trim();
  if (!/^fbff_[A-Za-z0-9_-]{43,128}$/.test(credential)) throw new Error('Invalid client credential');
  const central = createCentralFetch({ credential });
  sessions = createSessions({ directory: '/var/lib/farm-tracker-web/sessions', key, central });
  signIn = createSignIn({ clientId: 'tracker-web', origin: 'https://tracker.noiseflood.farm', central,
    cookie: '__Host-tracker_signin' });
} catch {
  console.error('Tracker web configuration is unavailable. Complete scripts/setup_web.py for the selected Farm user and check private file permissions before restarting farm-tracker-web.service.');
  process.exit(78);
}
const server = createApp(sessions, { signIn });
sessions.sweep();
const sweep = setInterval(() => sessions.sweep(), 12 * 3600000);
sweep.unref();
server.listen(8793, '127.0.0.1');
for (const signal of ['SIGTERM', 'SIGINT']) process.on(signal, () => {
  clearInterval(sweep);
  server.close(() => { sessions.dispose(); process.exit(0); });
  setTimeout(() => process.exit(1), 20000).unref();
});
