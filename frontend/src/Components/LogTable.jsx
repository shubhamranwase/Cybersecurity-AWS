import { formatTimestamp } from '../utils/severity';

const PRIVILEGED_USERS = new Set(['root', 'admin', 'unknown-user']);

export default function LogTable({ logs }) {
  if (!logs || logs.length === 0) {
    return <p className="empty-state">No CloudTrail login events recorded.</p>;
  }

  return (
    <div className="log-table-wrap">
      <table className="log-table">
        <thead>
          <tr>
            <th>Timestamp</th>
            <th>Principal</th>
            <th>Event</th>
            <th>Source IP</th>
          </tr>
        </thead>
        <tbody>
          {logs.map((log, i) => {
            const isFlagged = PRIVILEGED_USERS.has(String(log.username).toLowerCase());
            return (
              <tr key={`${log.event_time}-${log.username}-${i}`}>
                <td className="log-table__time" data-label="Timestamp">
                  {formatTimestamp(log.event_time)}
                </td>
                <td data-label="Principal">
                  <span className={`user-chip ${isFlagged ? 'user-chip--warn' : ''}`}>
                    {log.username}
                  </span>
                </td>
                <td className="log-table__event" data-label="Event">
                  <span className="event-tag">{log.event_name}</span>
                </td>
                <td className="log-table__ip" data-label="Source IP">
                  {log.source_ip}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
