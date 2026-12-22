// Entry point for the Forge Custom UI React application.
// Mounts the React UI immediately without top-level `@forge/bridge` imports so
// the panel interface always renders visibly before bridge initialization or analysis starts.
import React from 'react';
import { createRoot } from 'react-dom/client';
import App from './App.jsx';
import './styles.css';

const rootElement = document.getElementById('root');

try {
  createRoot(rootElement).render(
    <React.StrictMode>
      <App />
    </React.StrictMode>
  );
} catch (err) {
  if (rootElement) {
    rootElement.textContent = `Security Triage failed to initialise: ${err?.message || 'Unknown error'}`;
  }
}
