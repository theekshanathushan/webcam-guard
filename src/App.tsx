import { useEffect, useState } from 'react';
import { useAuthenticator } from '@aws-amplify/ui-react';
import { generateClient } from 'aws-amplify/data';
import type { Schema } from '../amplify/data/resource';
import './App.css';

const client = generateClient<Schema>();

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

export default function App() {
  const [events, setEvents] = useState<Schema['CameraEvent']['type'][]>([]);
  const { signOut } = useAuthenticator();
  const orderedEvents = [...events].sort(
    (first, second) => timestampValue(second.usedAt) - timestampValue(first.usedAt),
  );

  useEffect(() => {
    const sub = client.models.CameraEvent.observeQuery().subscribe({
      next: ({ items }) => setEvents([...items]),
    });
    return () => sub.unsubscribe();
  }, []);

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
              <p className="section-description">Recent webcam access on your devices.</p>
            </div>
            <div className="event-count" aria-live="polite">
              <strong>{orderedEvents.length}</strong>
              <span>{orderedEvents.length === 1 ? 'event' : 'events'}</span>
            </div>
          </div>

          <div className="events-surface">
            <table className="events-table">
              <thead>
                <tr>
                  <th scope="col">Application</th>
                  <th scope="col">Device</th>
                  <th scope="col">Local time</th>
                </tr>
              </thead>
              <tbody>
                {orderedEvents.length === 0 ? (
                  <tr>
                    <td className="empty-state" colSpan={3}>
                      <span className="empty-mark" aria-hidden="true" />
                      <strong>No camera events yet</strong>
                      <span>New activity will appear here.</span>
                    </td>
                  </tr>
                ) : (
                  orderedEvents.map((event) => (
                    <tr key={event.id}>
                      <td data-label="Application">
                        <span className="app-indicator" aria-hidden="true" />
                        <span className="cell-primary">{event.appName || 'Unknown app'}</span>
                      </td>
                      <td data-label="Device" className="device-cell">
                        {event.device || 'Unknown device'}
                      </td>
                      <td data-label="Local time" className="time-cell">
                        {localDateTime(event.usedAt)}
                      </td>
                    </tr>
                  ))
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