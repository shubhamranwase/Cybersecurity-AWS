import { Globe, Send, Tag, Clock } from 'lucide-react';
import { formatTimestamp, getSeverityLabel } from '../utils/severity';

export default function AlertCard({
  title,
  severity,
  type,
  region,
  status,
  updated_at,
  onEscalate,
}) {
  const label = getSeverityLabel(severity);

  return (
    <article className={`alert-card alert-card--${label}`}>
      <div className="alert-card__bar">
        <span className={`severity-badge severity-badge--${label}`}>
          {label}
          {typeof severity === 'number' ? ` · ${severity.toFixed(1)}` : ''}
        </span>

        <div className="alert-card__actions">
          <span className={`status-pill status-pill--${status}`}>
            <span className="status-pill__dot" />
            {status}
          </span>
          {onEscalate && (
            <button
              type="button"
              className="btn-icon"
              title="Escalate via SNS Alert"
              aria-label={`Escalate ${title}`}
              onClick={() => onEscalate({ title, severity: label, type, region })}
            >
              <Send size={13} />
              <span>Escalate</span>
            </button>
          )}
        </div>
      </div>

      <h3 className="alert-card__title">{title}</h3>

      <div className="alert-card__meta">
        <span className="meta-item">
          <Globe size={13} />
          {region}
        </span>
        <span className="meta-item meta-item--mono">
          <Tag size={13} />
          {type}
        </span>
        {updated_at && (
          <span className="meta-item">
            <Clock size={13} />
            {formatTimestamp(updated_at)}
          </span>
        )}
      </div>
    </article>
  );
}
