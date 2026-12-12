import { RefreshCw, Terminal } from 'lucide-react';
import { formatTimestamp } from '../utils/severity';

function getLogLevelClass(message = '') {
  const upper = message.toUpperCase();
  if (upper.includes('ERROR') || upper.includes('CRITICAL')) return 'log-entry--error';
  if (upper.includes('WARN')) return 'log-entry--warn';
  return '';
}

export default function CloudWatchLogsPanel({
  logs,
  logGroup,
  minutes,
  loading,
  onChangeGroup,
  onChangeMinutes,
  onFetchLogs,
}) {
  const handleSubmit = (e) => {
    e.preventDefault();
    if (!logGroup.trim()) return;
    onFetchLogs();
  };

  return (
    <div className="cw-panel">
      <form className="cw-controls" onSubmit={handleSubmit}>
        <label className="cw-field">
          <span className="cw-field__label">Log Group</span>
          <input
            type="text"
            className="input-control"
            value={logGroup}
            onChange={(e) => onChangeGroup(e.target.value)}
            placeholder="/aws/cloudtrail"
            required
          />
        </label>

        <label className="cw-field cw-field--compact">
          <span className="cw-field__label">Window</span>
          <select
            className="input-control"
            value={minutes}
            onChange={(e) => onChangeMinutes(Number(e.target.value))}
          >
            <option value={15}>Last 15m</option>
            <option value={30}>Last 30m</option>
            <option value={60}>Last 1h</option>
            <option value={360}>Last 6h</option>
          </select>
        </label>

        <button
          type="submit"
          className="btn-secondary cw-submit"
          disabled={loading || !logGroup.trim()}
        >
          <RefreshCw size={14} className={loading ? 'spin' : ''} />
          <span>{loading ? 'Querying...' : 'Query Logs'}</span>
        </button>
      </form>

      {!logs || logs.length === 0 ? (
        <div className="empty-state empty-state--with-icon">
          <Terminal size={18} />
          <span>No CloudWatch log events found for this window.</span>
        </div>
      ) : (
        <div className="cw-log-list">
          {logs.map((entry, idx) => (
            <div
              key={`${entry.timestamp}-${entry.log_stream}-${idx}`}
              className={`log-entry ${getLogLevelClass(entry.message)}`}
            >
              <div className="log-entry__meta">
                <span>{formatTimestamp(entry.timestamp)}</span>
                <span className="log-entry__stream">{entry.log_stream}</span>
              </div>
              <pre className="log-entry__message">{entry.message}</pre>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
