import { useEffect, useState } from 'react';
import { useAuthenticator } from '@aws-amplify/ui-react';
import { generateClient } from 'aws-amplify/data';
import type { Schema } from '../amplify/data/resource';

const client = generateClient<Schema>();
type Permission = 'allow' | 'ask' | 'block';
type CameraEvent = Schema['CameraEvent']['type'];

const FRIENDLY: Record<string, string> = {
  'windowscamera.exe': 'Windows Camera', 'chrome.exe': 'Google Chrome', 'msedge.exe': 'Microsoft Edge',
  'firefox.exe': 'Firefox', 'zoom.exe': 'Zoom', 'ms-teams.exe': 'Microsoft Teams',
  'whatsapp.exe': 'WhatsApp', 'cursor.exe': 'Cursor',
};
const RESULTS: Record<string, [string, string]> = {
  Allowed: ['Allowed automatically', 'good'], Asked: ['You were asked', 'info'],
  Stopped: ['You stopped it', 'bad'], Blocked: ['Blocked and closed', 'bad'],
  'Block failed': ['Could not be blocked', 'warn'],
};
const CHOICES: [Permission, string][] = [['allow', 'Allow'], ['ask', 'Ask me'], ['block', 'Block']];
const HELP: Record<Permission, string> = {
  allow: 'Can use the camera without asking.',
  ask: 'You get a popup each time.',
  block: 'Closed as soon as it uses the camera.',
};

const key = (name: string) => name.trim().toLowerCase();
const unknown = (name: string) => /^PID \d+$/i.test(name);
const friendly = (name: string) => (unknown(name) ? 'Unidentified app' : FRIENDLY[key(name)] ?? name.replace(/\.exe$/i, ''));
const time = (value?: string | null) => (value ? Date.parse(value) || 0 : 0);
const clock = (value: number) => new Date(value).toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit' });
function day(value: number) {
  if (!value) return 'Unknown date';
  const date = new Date(value).toDateString();
  if (date === new Date().toDateString()) return 'Today';
  if (date === new Date(Date.now() - 86400000).toDateString()) return 'Yesterday';
  return new Date(value).toLocaleDateString(undefined, { day: 'numeric', month: 'long', year: 'numeric' });
}

const CSS = `
.wg{min-height:100vh;width:100%;background:#0f1411;color:#eef4ef;font:16px/1.5 "Segoe UI",system-ui,sans-serif;text-align:left}
.wg *{box-sizing:border-box}
.wg main{max-width:820px;margin:0 auto;padding:24px 16px 60px}
.wg header{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:24px}
.wg h1{font-size:26px;margin:0;color:inherit}.wg h2{font-size:20px;margin:32px 0 4px;color:inherit}
.wg p{margin:0}.wg .muted{color:#9fb0a4}
.wg button{font:600 15px "Segoe UI",sans-serif;border:1px solid #36443a;background:transparent;color:#eef4ef;border-radius:10px;padding:10px 18px;cursor:pointer}
.wg button:hover:not(:disabled){background:#243028}
.wg button:focus-visible{outline:3px solid #b5f36a;outline-offset:2px}
.wg .card{background:#171e19;border:1px solid #29342c;border-radius:14px;padding:16px 18px;margin-top:12px}
.wg .row{display:flex;justify-content:space-between;align-items:center;gap:14px;flex-wrap:wrap}
.wg .name{font-size:18px;font-weight:600}
.wg .seg{display:flex;gap:6px}
.wg .seg button.allow.on{background:#b5f36a;border-color:#b5f36a;color:#10160f}
.wg .seg button.ask.on{background:#8fc7ff;border-color:#8fc7ff;color:#0d1620}
.wg .seg button.block.on{background:#ff7b7b;border-color:#ff7b7b;color:#1d0c0c}
.wg .tag{border-radius:99px;padding:4px 12px;font-size:14px;font-weight:600;white-space:nowrap}
.wg .good{background:#233519;color:#b5f36a}.wg .info{background:#182a3b;color:#8fc7ff}
.wg .bad{background:#3a1e1e;color:#ff9a9a}.wg .warn{background:#3a2f15;color:#ffd166}
.wg .error{background:#3a1e1e;color:#ffb4b4;border-radius:10px;padding:12px}
`;

export default function App() {
  const [events, setEvents] = useState<CameraEvent[]>([]);
  const [allowed, setAllowed] = useState<Schema['TrustedApp']['type'][]>([]);
  const [blocked, setBlocked] = useState<Schema['BlockedApp']['type'][]>([]);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const [limit, setLimit] = useState(10);
  const { signOut } = useAuthenticator();

  useEffect(() => {
    const subs = [
      client.models.CameraEvent.observeQuery().subscribe({ next: ({ items }) => setEvents([...items]) }),
      client.models.TrustedApp.observeQuery().subscribe({ next: ({ items }) => setAllowed([...items]) }),
      client.models.BlockedApp.observeQuery().subscribe({ next: ({ items }) => setBlocked([...items]) }),
    ];
    return () => subs.forEach((sub) => sub.unsubscribe());
  }, []);

  const history = [...events].sort((a, b) => time(b.usedAt) - time(a.usedAt));
  const apps = new Map<string, string>();
  [...history, ...allowed, ...blocked].forEach((item) => {
    if (item.appName && !unknown(item.appName)) apps.set(key(item.appName), item.appName.trim());
  });
  const permissionOf = (name: string): Permission =>
    blocked.some((a) => key(a.appName) === key(name)) ? 'block'
      : allowed.some((a) => key(a.appName) === key(name)) ? 'allow' : 'ask';

  async function setPermission(name: string, permission: Permission) {
    setSaving(true);
    setError('');
    try {
      const match = (a: { appName: string }) => key(a.appName) === key(name);
      if (permission === 'allow' && !allowed.some(match)) {
        const result = await client.models.TrustedApp.create({ appName: name });
        if (result.errors) throw new Error(result.errors[0].message);
      }
      if (permission === 'block' && !blocked.some(match)) {
        const result = await client.models.BlockedApp.create({ appName: name });
        if (result.errors) throw new Error(result.errors[0].message);
      }
      const removals = [
        ...(permission === 'allow' ? [] : allowed.filter(match).map((a) => client.models.TrustedApp.delete({ id: a.id }))),
        ...(permission === 'block' ? [] : blocked.filter(match).map((a) => client.models.BlockedApp.delete({ id: a.id }))),
      ];
      const failed = (await Promise.all(removals)).find((r) => r.errors);
      if (failed?.errors) throw new Error(failed.errors[0].message);
    } catch (e) {
      setError(`Could not save your choice. ${e instanceof Error ? e.message : ''}`);
    } finally {
      setSaving(false);
    }
  }

  const latest = history[0];
  const shown = history.slice(0, limit);

  return (
    <div className="wg">
      <style>{CSS}</style>
      <main>
        <header>
          <h1>🛡️ Webcam Guard</h1>
          <button type="button" onClick={signOut}>Sign out</button>
        </header>

        <div className="card">
          <p className="muted">Last camera use</p>
          <p className="name">
            {latest ? `${friendly(latest.appName ?? '')}, ${day(time(latest.usedAt))} at ${clock(time(latest.usedAt))}` : 'Nothing recorded yet'}
          </p>
        </div>

        <h2>Who can use your camera?</h2>
        <p className="muted">Pick one choice for each app.</p>
        {error && <p className="error" role="alert">{error}</p>}
        {apps.size === 0 && <div className="card muted">Apps appear here after they use your camera.</div>}
        {[...apps.values()].map((name) => {
          const current = permissionOf(name);
          return (
            <div className="card row" key={key(name)}>
              <div>
                <p className="name">{friendly(name)}</p>
                <p className="muted">{HELP[current]}</p>
              </div>
              <div className="seg" role="group" aria-label={`Permission for ${friendly(name)}`}>
                {CHOICES.map(([value, label]) => (
                  <button key={value} type="button" disabled={saving} aria-pressed={current === value}
                    className={`${value}${current === value ? ' on' : ''}`}
                    onClick={() => { if (current !== value) void setPermission(name, value); }}>
                    {label}
                  </button>
                ))}
              </div>
            </div>
          );
        })}

        <h2>History</h2>
        <p className="muted">Newest first.</p>
        {history.length === 0 && <div className="card muted">No camera use recorded.</div>}
        {shown.map((event, index) => {
          const when = time(event.usedAt);
          const [label, tone] = RESULTS[event.action ?? ''] ?? ['Recorded', 'info'];
          const newDay = index === 0 || day(when) !== day(time(shown[index - 1].usedAt));
          return (
            <div key={event.id}>
              {newDay && <h2 style={{ fontSize: 16, marginTop: 20 }}>{day(when)}</h2>}
              <div className="card row">
                <div>
                  <p className="name">{friendly(event.appName ?? '')}</p>
                  <p className="muted">{when ? clock(when) : ''} on {event.device || 'unknown device'}</p>
                </div>
                <span className={`tag ${tone}`}>{label}</span>
              </div>
            </div>
          );
        })}
        {history.length > limit && (
          <p style={{ marginTop: 16 }}>
            <button type="button" onClick={() => setLimit(limit + 20)}>Show older events</button>
          </p>
        )}
      </main>
    </div>
  );
}