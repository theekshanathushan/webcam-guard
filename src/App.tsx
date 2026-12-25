import { useEffect, useState } from 'react';
import { generateClient } from 'aws-amplify/data';
import type { Schema } from '../amplify/data/resource';

const client = generateClient<Schema>();

export default function App() {
  const [events, setEvents] = useState<Schema['CameraEvent']['type'][]>([]);

  useEffect(() => {
    const sub = client.models.CameraEvent.observeQuery().subscribe({
      next: ({ items }) => setEvents([...items]),
    });
    return () => sub.unsubscribe();
  }, []);

  return (
    <main>
      <h1>Webcam Guard</h1>
      {events.length === 0 && <p>No camera events yet.</p>}
      <ul>
        {events.map((e) => (
          <li key={e.id}>{e.appName} on {e.device} at {e.usedAt}</li>
        ))}
      </ul>
    </main>
  );
}