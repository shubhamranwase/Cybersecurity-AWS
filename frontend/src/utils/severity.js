export const SEVERITY_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];

export const SEVERITY_COLORS = {
  CRITICAL: '#f43f5e',
  HIGH: '#f97316',
  MEDIUM: '#eab308',
  LOW: '#10b981',
};

export function getSeverityLabel(severity) {
  if (typeof severity === 'string') {
    const normalized = severity.trim().toUpperCase();
    return SEVERITY_ORDER.includes(normalized) ? normalized : 'LOW';
  }
  const numeric = Number(severity);
  if (Number.isNaN(numeric)) return 'LOW';
  if (numeric >= 9) return 'CRITICAL';
  if (numeric >= 7) return 'HIGH';
  if (numeric >= 4) return 'MEDIUM';
  return 'LOW';
}

export function formatTimestamp(value) {
  if (!value) return '—';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return date.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}
