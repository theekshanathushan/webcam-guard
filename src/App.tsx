import { useEffect, useState } from 'react';
import { useAuthenticator } from '@aws-amplify/ui-react';
import { generateClient } from 'aws-amplify/data';
import type { Schema } from '../amplify/data/resource';
import './App.css';

const client = generateClient<Schema>();
const CREATE_TRUSTED_APP = `mutation CreateTrustedApp($input: CreateTrustedAppInput!) {
  createTrustedApp(input: $input) { id appName }
}`;

function timestampValue(value: string | null | undefined) {
  if (!value) return 0;
  const timestamp = Date.parse(value);
  return Number.isNaN(timestamp) ? 0 : timestamp;
}

function localDateTime(value: string | null | undefined) {
  if (!value || Number.isNaN(Date.parse(value))) return 'Time unavailable';
  return new Date(value).toLocaleString(undefined, {
    dateStyle: 'medium',
    timeStyle: 'short',
  });
}

function appNameKey(value: string) {
  return value.trim().toLowerCase();
}

export default function App() {
  const [events, setEvents] = useState<Schema['CameraEvent']['type'][]>([]);
  const [trustedApps, setTrustedApps] = useState<Schema['TrustedApp']['type'][]>([]);
  const [pendingApps, setPendingApps] = useState<Set<string>>(() => new Set());
  const [trustError, setTrustError] = useState('');
  const { signOut } = useAuthenticator();
  const orderedEvents = [...events].sort(
    (first, second) => timestampValue(second.usedAt) - timestampValue(first.usedAt),
  );
  const trustedNames = new Set(trustedApps.map((app) => appNameKey(app.appName)));

  useEffect(() => {
    const eventsSub = client.models.CameraEvent.observeQuery().subscribe({
      next: ({ items }) => setEvents([...items]),
    });
    const trustedAppsSub = client.models.TrustedApp.observeQuery().subscribe({
      next: ({ items }) => setTrustedApps([...items]),
    });
    return () => {
      eventsSub.unsubscribe();
      trustedAppsSub.unsubscribe();
    };
  }, []);

  async function toggleTrustedApp(appName: string) {
    const name = appName.trim();
    const key = appNameKey(name);
    if (!key || pendingApps.has(key)) return;

    setPendingApps((current) => new Set(current).add(key));
    setTrustError('');
    try {
      const matchingApps = trustedApps.filter((app) => appNameKey(app.appName) === key);
      if (matchingApps.length > 0) {
        const results = await Promise.all(
          matchingApps.map((app) => client.models.TrustedApp.delete({ id: app.id })),
        );
        const error = results.flatMap((result) => result.errors ?? [])[0];
        if (error) throw new Error(error.message);
      } else {
        const result = await client.graphql({
          query: CREATE_TRUSTED_APP,
          variables: { input: { appName: name } },
        });
        if ('errors' in result && result.errors?.length) {
          throw new Error(result.errors[0].message);
        }
      }
    } catch (error) {
      setTrustError(error instanceof Error ? error.message : 'Could not update trusted apps.');
    } finally {
      setPendingApps((current) => {
        const next = new Set(current);
        next.delete(key);
        return next;
      });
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
          <button className="sign-out" onClick={signOut} type="button">
            Sign out
          </button>
        </header>

        <section className="activity" aria-labelledby="activity-title">
          <div className="section-heading">
            <div>
              <p className="eyebrow"><span className="live-dot" /> Live activity</p>
              <h1 id="activity-title">Camera events</h1>
              <p className="section-description">Recent webcam access on your devices. Untrusted apps are flagged.</p>
            </div>
            <div className="event-count" aria-live="polite">
              <strong>{orderedEvents.length}</strong>
              <span>{orderedEvents.length === 1 ? 'event' : 'events'}</span>
            </div>
          </div>

          {trustError && <p className="trust-error" role="alert">{trustError}</p>}
          <div className="events-surface">
            <table className="events-table">
              <thead>
                <tr>
                  <th scope="col">Application</th>
                  <th scope="col">Device</th>
                  <th scope="col">Local time</th>
                  <th scope="col">Trust</th>
                </tr>
              </thead>
              <tbody>
                {orderedEvents.length === 0 ? (
                  <tr>
                    <td className="empty-state" colSpan={4}>
                      <span className="empty-mark" aria-hidden="true" />
                      <strong>No camera events yet</strong>
                      <span>New activity will appear here.</span>
                    </td>
                  </tr>
                ) : (
                  orderedEvents.map((event) => {
                    const appName = event.appName?.trim() ?? '';
                    const isTrusted = appName !== '' && trustedNames.has(appNameKey(appName));
                    const isPending = appName !== '' && pendingApps.has(appNameKey(appName));
                    return (
                    <tr className={isTrusted ? 'event-trusted' : 'event-untrusted'} key={event.id}>
                      <td data-label="Application">
                        <span className="app-indicator" aria-hidden="true" />
                        <span className="cell-primary">{appName || 'Unknown app'}</span>
                      </td>
                      <td data-label="Device" className="device-cell">
                        {event.device || 'Unknown device'}
                      </td>
                      <td data-label="Local time" className="time-cell">
                        {localDateTime(event.usedAt)}
                      </td>
                      <td data-label="Trust" className="trust-cell">
                        <button
                          aria-pressed={isTrusted}
                          className={`trust-button${isTrusted ? ' is-trusted' : ''}`}
                          disabled={!appName || isPending}
                          onClick={() => void toggleTrustedApp(appName)}
                          type="button"
                        >
                          {isPending ? 'Saving...' : isTrusted ? 'Untrust' : 'Trust app'}
                        </button>
                      </td>
                    </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
          <footer className="activity-footer">
            <span className="live-dot" /> Updates appear as activity is recorded
          </footer>
        </section>
      </div>
    </main>
  );
}