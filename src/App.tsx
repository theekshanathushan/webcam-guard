import { useEffect, useState } from 'react';
import { useAuthenticator } from '@aws-amplify/ui-react';
import { generateClient } from 'aws-amplify/data';
import type { Schema } from '../amplify/data/resource';
import './App.css';

const client = generateClient<Schema>();
type Permission = 'allow' | 'block' | 'ask';
const key = (value: string) => value.trim().toLowerCase();
const time = (value?: string | null) => (value ? Date.parse(value) || 0 : 0);

export default function App() {
  const [events, setEvents] = useState<Schema['CameraEvent']['type'][]>([]);
  const [allowed, setAllowed] = useState<Schema['TrustedApp']['type'][]>([]);
  const [blocked, setBlocked] = useState<Schema['BlockedApp']['type'][]>([]);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const { signOut } = useAuthenticator();

  useEffect(() => {
    const subs = [
      client.models.CameraEvent.observeQuery().subscribe({ next: ({ items }) => setEvents([...items]) }),
      client.models.TrustedApp.observeQuery().subscribe({ next: ({ items }) => setAllowed([...items]) }),
      client.models.BlockedApp.observeQuery().subscribe({ next: ({ items }) => setBlocked([...items]) }),
    ];
    return () => subs.forEach((sub) => sub.unsubscribe());
  }, []);

  const ordered = [...events].sort((a, b) => time(b.usedAt) - time(a.usedAt));
  const names = new Map<string, string>();
  [...events, ...allowed, ...blocked].forEach((item) => {
    if (item.appName) names.set(key(item.appName), item.appName.trim());
  });

  const permissionOf = (name: string): Permission =>
    blocked.some((a) => key(a.appName) === key(name)) ? 'block'
      : allowed.some((a) => key(a.appName) === key(name)) ? 'allow' : 'ask';

  async function setPermission(name: string, permission: Permission) {
    setSaving(true);
    setError('');
    try {
      const match = (a: { appName: string }) => key(a.appName) === key(name);
      // add the new rule first, then remove the opposite one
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
      setError(e instanceof Error ? e.message : 'Could not update permission.');
    } finally {
      setSaving(false);
    }
  }

  return (
    <main className="dashboard">
      <div className="dashboard-shell">
        <header className="topbar">
          <div className="brand" aria-label="Webcam Guard">
            <span className="brand-mark" aria-hidden="true"><span /></span>
            <span>Webcam <strong>Guard</strong></span>
          </div>
          <button className="sign-out" onClick={signOut} type="button">Sign out</button>
        </header>

        <section className="activity">
          <div className="section-heading">
            <div>
              <p className="eyebrow"><span className="live-dot" /> Security</p>
              <h1>App permissions</h1>
              <p className="section-description">Choose which apps may use your camera.</p>
            </div>
          </div>
          {error && <p className="trust-error" role="alert">{error}</p>}
          <div className="events-surface">
            <table className="events-table">
              <thead><tr><th>Application</th><th>Permission</th><th>Change</th></tr></thead>
              <tbody>
                {[...names.values()].map((name) => {
                  const current = permissionOf(name);
                  return (
                    <tr key={key(name)} className={current === 'allow' ? 'event-trusted' : 'event-untrusted'}>
                      <td data-label="Application"><span className="cell-primary">{name}</span></td>
                      <td data-label="Permission">
                        {current === 'allow' ? 'Allowed' : current === 'block' ? 'Blocked' : 'Ask'}
                      </td>
                      <td data-label="Change" className="trust-cell">
                        {(['allow', 'block', 'ask'] as const).map((option) => (
                          <button key={option} type="button" style={{ marginRight: 8 }}
                            className={`trust-button${current === option ? ' is-trusted' : ''}`}
                            aria-pressed={current === option}
                            disabled={saving || current === option}
                            onClick={() => void setPermission(name, option)}>
                            {option === 'allow' ? 'Allow' : option === 'block' ? 'Block' : 'Ask'}
                          </button>
                        ))}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>

        <section className="activity">
          <div className="section-heading">
            <div>
              <p className="eyebrow"><span className="live-dot" /> Live activity</p>
              <h1>Camera events</h1>
            </div>
            <div className="event-count"><strong>{ordered.length}</strong><span>events</span></div>
          </div>
          <div className="events-surface">
            <table className="events-table">
              <thead><tr><th>Application</th><th>Device</th><th>Local time</th><th>Result</th></tr></thead>
              <tbody>
                {ordered.length === 0 ? (
                  <tr><td className="empty-state" colSpan={4}><strong>No camera events yet</strong></td></tr>
                ) : ordered.map((event) => (
                  <tr key={event.id} className={event.action === 'Allowed' ? 'event-trusted' : 'event-untrusted'}>
                    <td data-label="Application"><span className="cell-primary">{event.appName || 'Unknown app'}</span></td>
                    <td data-label="Device" className="device-cell">{event.device || 'Unknown device'}</td>
                    <td data-label="Local time" className="time-cell">
                      {time(event.usedAt) ? new Date(time(event.usedAt)).toLocaleString() : 'Time unavailable'}
                    </td>
                    <td data-label="Result">{event.action || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      </div>
    </main>
  );
}