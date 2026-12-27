import { useEffect, useState } from 'react';
import { useAuthenticator } from '@aws-amplify/ui-react';
import { generateClient } from 'aws-amplify/data';
import type { Schema } from '../amplify/data/resource';

const client = generateClient<Schema>();
type Permission = 'allow' | 'ask' | 'block';
type CameraEvent = Schema['CameraEvent']['type'];
type Rule = Schema['TrustedApp']['type'] | Schema['BlockedApp']['type'];
type Identity = {
  appName?: string | null; packageFamily?: string | null; signer?: string | null; publisher?: string | null;
  sha256?: string | null; path?: string | null; verification?: string | null;
};
type Kind = 'package' | 'publisher' | 'hash';
type Basis = { kind: Kind; value: string };
// One app = one verified identity. A fake chrome.exe is a different app from real Chrome.
type Entry = { id: string; name: string; basis: Basis | null; sample: Identity; legacy: boolean };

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
const clean = (value?: string | null) => (value ?? '').trim();

// Same rules as agent.py / identity.trust_basis. Allow rules only ever match a basis.
function basisOfEvent(e: Identity): Basis | null {
  if (e.verification !== 'Valid' && e.verification !== 'NotSigned') return null; // verification failed
  if (clean(e.packageFamily)) return { kind: 'package', value: key(clean(e.packageFamily)) };
  if (e.verification === 'Valid' && clean(e.signer)) return { kind: 'publisher', value: clean(e.signer) };
  if (e.verification === 'NotSigned' && clean(e.sha256)) return { kind: 'hash', value: key(clean(e.sha256)) };
  return null;
}
function basisOfRule(r: Identity): Basis | null {
  if (clean(r.packageFamily)) return { kind: 'package', value: key(clean(r.packageFamily)) };
  if (clean(r.signer)) return { kind: 'publisher', value: clean(r.signer) };
  if (clean(r.sha256)) return { kind: 'hash', value: key(clean(r.sha256)) };
  return null; // old name-only rule
}
const entryId = (name: string, basis: Basis | null, sha?: string | null) =>
  basis ? `${basis.kind}:${basis.value}${basis.kind === 'publisher' ? `:${key(name)}` : ''}` : `unverified:${key(name)}:${key(clean(sha))}`;
const allowsEntry = (r: Rule, e: Entry) => {
  const b = basisOfRule(r);
  return !!b && !!e.basis && b.kind === e.basis.kind && b.value === e.basis.value
    && (b.kind !== 'publisher' || key(r.appName) === key(e.name));
};
const blocksEntry = (r: Rule, e: Entry) => {
  const b = basisOfRule(r);
  if (!b) return key(r.appName) === key(e.name); // old block rules still match by name
  if (b.kind === 'package') return key(clean(e.sample.packageFamily)) === b.value;
  if (b.kind === 'publisher') return clean(e.sample.signer) === b.value && key(r.appName) === key(e.name);
  return key(clean(e.sample.sha256)) === b.value;
};
const isVerified = (basis: Basis | null) => basis?.kind === 'publisher' || basis?.kind === 'package';
const title = (name: string, basis: Basis | null, mismatch = false) =>
  !mismatch && isVerified(basis) ? friendly(name) : unknown(name) ? 'Unidentified app' : name;
function who(e: Identity, basis: Basis | null, legacy = false) {
  if (legacy) return 'Unverified';
  if (basis?.kind === 'publisher') return `Verified: ${clean(e.publisher) || clean(e.signer)}`;
  if (basis?.kind === 'package') return `Verified: ${clean(e.publisher) || clean(e.packageFamily)}`;
  return 'Unverified';
}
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
.wg button:disabled{opacity:.45;cursor:not-allowed}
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
  const apps = new Map<string, Entry>();
  const add = (entry: Entry) => { if (!apps.has(entry.id)) apps.set(entry.id, entry); };
  history.forEach((e) => {
    if (!e.appName || unknown(e.appName)) return;
    const basis = basisOfEvent(e);
    add({ id: entryId(e.appName, basis, e.sha256), name: e.appName.trim(), basis, sample: e, legacy: false });
  });
  [...allowed, ...blocked].forEach((r) => {
    const basis = basisOfRule(r);
    const legacy = !basis;
    if (legacy && [...apps.values()].some((e) => key(e.name) === key(r.appName))) return; // shown on that app's card
    add({ id: legacy ? `name:${key(r.appName)}` : entryId(r.appName, basis), name: r.appName.trim(), basis, sample: r, legacy });
  });
  const permissionOf = (e: Entry): Permission =>
    blocked.some((r) => blocksEntry(r, e)) ? 'block' : allowed.some((r) => allowsEntry(r, e)) ? 'allow' : 'ask';
  const reconfirm = (e: Entry) =>
    !e.legacy && allowed.some((r) => !basisOfRule(r) && key(r.appName) === key(e.name));
  const hasMismatch = (e: Entry) =>
    !e.legacy && !allowed.some((r) => allowsEntry(r, e))
    && allowed.some((r) => !!basisOfRule(r) && key(r.appName) === key(e.name));
  const eventMismatch = (e: CameraEvent) => {
    if (!e.appName || unknown(e.appName) || !e.verification) return false;
    const basis = basisOfEvent(e);
    const entry: Entry = { id: '', name: e.appName.trim(), basis, sample: e, legacy: false };
    return hasMismatch(entry);
  };

  function ruleInput(e: Entry, forBlock: boolean) {
    const s = e.sample;
    const input: { appName: string; path?: string; publisher?: string; packageFamily?: string; signer?: string; sha256?: string } =
      { appName: e.name };
    if (clean(s.path)) input.path = clean(s.path);
    if (e.basis && e.basis.kind !== 'hash' && clean(s.publisher)) input.publisher = clean(s.publisher);
    if (e.basis?.kind === 'package') input.packageFamily = clean(s.packageFamily);
    else if (e.basis?.kind === 'publisher') input.signer = clean(s.signer);
    else if (e.basis?.kind === 'hash' || (forBlock && clean(s.sha256))) input.sha256 = clean(s.sha256);
    return input;
  }

  async function setPermission(entry: Entry, permission: Permission) {
    setSaving(true);
    setError('');
    try {
      if (permission === 'allow' && !entry.basis) throw new Error('This app could not be verified, so it cannot be always allowed.');
      if (permission === 'allow' && !allowed.some((r) => allowsEntry(r, entry))) {
        const result = await client.models.TrustedApp.create(ruleInput(entry, false));
        if (result.errors) throw new Error(result.errors[0].message);
      }
      if (permission === 'block' && !blocked.some((r) => blocksEntry(r, entry))) {
        const result = await client.models.BlockedApp.create(ruleInput(entry, true));
        if (result.errors) throw new Error(result.errors[0].message);
      }
      const removals = [
        ...(permission === 'allow' ? [] : allowed.filter((r) => allowsEntry(r, entry)).map((a) => client.models.TrustedApp.delete({ id: a.id }))),
        // replacing an old name-only allow rule with an identity rule
        ...(permission === 'allow' ? allowed.filter((r) => !basisOfRule(r) && key(r.appName) === key(entry.name)).map((a) => client.models.TrustedApp.delete({ id: a.id })) : []),
        ...(permission === 'block' ? [] : blocked.filter((r) => blocksEntry(r, entry)).map((a) => client.models.BlockedApp.delete({ id: a.id }))),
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
            {latest ? `${title(latest.appName ?? '', basisOfEvent(latest), eventMismatch(latest))}, ${day(time(latest.usedAt))} at ${clock(time(latest.usedAt))}` : 'Nothing recorded yet'}
          </p>
        </div>

        <h2>Who can use your camera?</h2>
        <p className="muted">Pick one choice for each app.</p>
        {error && <p className="error" role="alert">{error}</p>}
        {apps.size === 0 && <div className="card muted">Apps appear here after they use your camera.</div>}
        {[...apps.values()].map((entry) => {
          const current = permissionOf(entry);
          const mismatch = hasMismatch(entry);
          const label = title(entry.name, entry.basis, mismatch);
          return (
            <div className="card" key={entry.id}>
              <div className="row">
                <div>
                  <p className="name">{label}</p>
                  <p style={{ color: isVerified(entry.basis) ? '#b5f36a' : '#ff9a9a', fontSize: 14, fontWeight: 600 }}>
                    {who(entry.sample, entry.basis, entry.legacy)}
                  </p>
                  <p className="muted">{HELP[current]}</p>
                  {reconfirm(entry) && current === 'ask' && <p className="tag warn">Old allow rule. Choose Allow again to confirm.</p>}
                </div>
                <div className="seg" role="group" aria-label={`Permission for ${label}`}>
                  {CHOICES.map(([value, text]) => {
                    const cantAllow = value === 'allow' && !entry.basis;
                    return (
                      <button key={value} type="button" disabled={saving || cantAllow} aria-pressed={current === value}
                        title={cantAllow ? 'This app could not be verified, so it cannot be always allowed.' : undefined}
                        className={`${value}${current === value ? ' on' : ''}`}
                        onClick={() => { if (current !== value) void setPermission(entry, value); }}>
                        {text}
                      </button>
                    );
                  })}
                </div>
              </div>
              {mismatch && (
                <p className="error" role="alert" style={{ marginTop: 10 }}>
                  Warning: Different identity from your trusted {entry.name}. This may be a fake or tampered app.
                </p>
              )}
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
          const basis = basisOfEvent(event);
          const mismatch = eventMismatch(event);
          return (
            <div key={event.id}>
              {newDay && <h2 style={{ fontSize: 16, marginTop: 20 }}>{day(when)}</h2>}
              <div className="card">
                <div className="row">
                  <div>
                    <p className="name">{title(event.appName ?? '', basis, mismatch)}</p>
                    <p className="muted">{when ? clock(when) : ''} on {event.device || 'unknown device'} · {who(event, basis)}</p>
                  </div>
                  <span className={`tag ${tone}`}>{label}</span>
                </div>
                {mismatch && (
                  <p className="error" role="alert" style={{ marginTop: 10 }}>
                    Warning: Different identity from your trusted {event.appName}. This may be a fake or tampered app.
                  </p>
                )}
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