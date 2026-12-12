import { Component } from 'react';
import Dashboard from './Dashboard';

class ErrorBoundary extends Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false, message: '' };
  }

  static getDerivedStateFromError(error) {
    return { hasError: true, message: error?.message || 'Unexpected render error' };
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="dashboard">
          <div className="error-banner" role="alert">
            <div>
              <strong>Dashboard encountered a rendering error:</strong> {this.state.message}
            </div>
            <button
              type="button"
              className="btn-secondary btn-secondary--sm"
              onClick={() => window.location.reload()}
            >
              Reload
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}

export default function App() {
  return (
    <ErrorBoundary>
      <Dashboard />
    </ErrorBoundary>
  );
}
