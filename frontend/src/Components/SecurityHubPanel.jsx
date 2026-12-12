import { ShieldCheck } from 'lucide-react';
import { getSeverityLabel } from '../utils/severity';

export default function SecurityHubPanel({ findings }) {
  if (!findings || findings.length === 0) {
    return (
      <div className="empty-state empty-state--with-icon">
        <ShieldCheck size={18} />
        <span>No active Security Hub findings.</span>
      </div>
    );
  }

  return (
    <div className="hub-list">
      {findings.map((item) => {
        const label = getSeverityLabel(item.severity);
        return (
          <div key={item.id} className="hub-item">
            <div className="hub-item__top">
              <div className="hub-item__title-row">
                <span className={`severity-badge severity-badge--${label}`}>
                  {label}
                </span>
                <h3 className="hub-item__title">{item.title}</h3>
              </div>
              <span className="hub-item__product">{item.product}</span>
            </div>
            <p className="hub-item__desc">{item.description}</p>
          </div>
        );
      })}
    </div>
  );
}
