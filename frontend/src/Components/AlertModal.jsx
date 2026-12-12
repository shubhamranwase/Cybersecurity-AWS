import { useState, useEffect } from 'react';
import { X, Send, CheckCircle2, AlertCircle } from 'lucide-react';

export default function AlertModal({ isOpen, initialFinding, onClose, onSend }) {
  const [subject, setSubject] = useState('');
  const [message, setMessage] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!isOpen) return;
    setResult(null);
    setError('');
    if (initialFinding) {
      setSubject(`[${initialFinding.severity}] ${initialFinding.title}`.slice(0, 100));
      setMessage(
        `Finding: ${initialFinding.title}\nType: ${initialFinding.type}\nRegion: ${initialFinding.region}\nSeverity: ${initialFinding.severity}`
      );
    } else {
      setSubject('AWS Security Alert');
      setMessage('');
    }
  }, [isOpen, initialFinding]);

  useEffect(() => {
    if (!isOpen) return undefined;
    const handleKeyDown = (e) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose]);

  if (!isOpen) return null;

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!message.trim()) {
      setError('Alert message is required.');
      return;
    }
    setSubmitting(true);
    setError('');
    setResult(null);
    try {
      const response = await onSend({
        subject: subject.trim().slice(0, 100),
        message: message.trim(),
      });
      setResult(response);
    } catch (err) {
      setError(err?.response?.data?.error || err.message || 'Failed to publish SNS alert.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose} role="presentation">
      <div
        className="modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="alert-modal-title"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="modal__header">
          <h2 id="alert-modal-title" className="modal__title">
            Publish SNS Security Alert
          </h2>
          <button type="button" className="modal__close" onClick={onClose} aria-label="Close">
            <X size={18} />
          </button>
        </div>

        <form className="modal__form" onSubmit={handleSubmit}>
          <label className="cw-field">
            <span className="cw-field__label">Subject (max 100 chars)</span>
            <input
              type="text"
              className="input-control"
              maxLength={100}
              value={subject}
              onChange={(e) => setSubject(e.target.value)}
              placeholder="Security Alert"
              required
            />
          </label>

          <label className="cw-field">
            <span className="cw-field__label">Message</span>
            <textarea
              className="input-control input-control--textarea"
              rows={4}
              value={message}
              onChange={(e) => setMessage(e.target.value)}
              placeholder="Describe the incident or threat details..."
              required
            />
          </label>

          {error && (
            <div className="inline-feedback inline-feedback--error">
              <AlertCircle size={15} />
              <span>{error}</span>
            </div>
          )}

          {result && (
            <div className="inline-feedback inline-feedback--success">
              <CheckCircle2 size={15} />
              <span>Alert published (Message ID: {result.message_id})</span>
            </div>
          )}

          <div className="modal__footer">
            <button type="button" className="btn-secondary" onClick={onClose}>
              Close
            </button>
            <button type="submit" className="btn-primary" disabled={submitting}>
              <Send size={14} />
              <span>{submitting ? 'Sending...' : 'Send Alert'}</span>
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
