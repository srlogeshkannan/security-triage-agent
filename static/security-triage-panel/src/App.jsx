import React, { useCallback, useEffect, useRef, useState } from 'react';

/**
 * Visual configuration for each urgency level returned by the backend classifier.
 * Keeps labels, severity meter steps (1-4), CSS modifier classes, and descriptions consistent.
 */
const URGENCY_META = {
  Critical: {
    level: 4,
    className: 'urgency-critical',
    description: 'Immediate triage recommended'
  },
  High: {
    level: 3,
    className: 'urgency-high',
    description: 'Prioritise security review'
  },
  Medium: {
    level: 2,
    className: 'urgency-medium',
    description: 'Potential security indicators'
  },
  Low: {
    level: 1,
    className: 'urgency-low',
    description: 'Routine review sufficient'
  }
};

// Interval (ms) to re-check `view.getContext()` while the panel is visible so Jira SPA
// issue switches are detected even if Jira reuses the iframe without firing an event.
const CONTEXT_POLL_INTERVAL_MS = 1500;

/**
 * Extracts the current Jira issue key (or numeric ID fallback) from a Forge `view.getContext()` object.
 */
function extractIssueIdentifier(ctx) {
  const raw =
    ctx?.extension?.issue?.key ??
    ctx?.extension?.issueKey ??
    ctx?.extension?.issue?.id ??
    ctx?.extension?.issueId ??
    null;

  return typeof raw === 'string' || typeof raw === 'number'
    ? String(raw).trim()
    : '';
}

/**
 * Inline SVG shield icon used for security classification and empty states.
 */
function ShieldIcon({ variant = 'neutral', className = 'icon' }) {
  if (variant === 'alert') {
    return (
      <svg className={className} viewBox="0 0 24 24" fill="none" aria-hidden="true">
        <path
          d="M12 2.5L4 6v6.2c0 5 3.4 9.6 8 10.8 4.6-1.2 8-5.8 8-10.8V6l-8-3.5z"
          stroke="currentColor"
          strokeWidth="1.8"
          strokeLinejoin="round"
        />
        <path d="M12 8v5" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
        <circle cx="12" cy="16.2" r="1.1" fill="currentColor" />
      </svg>
    );
  }

  if (variant === 'check') {
    return (
      <svg className={className} viewBox="0 0 24 24" fill="none" aria-hidden="true">
        <path
          d="M12 2.5L4 6v6.2c0 5 3.4 9.6 8 10.8 4.6-1.2 8-5.8 8-10.8V6l-8-3.5z"
          stroke="currentColor"
          strokeWidth="1.8"
          strokeLinejoin="round"
        />
        <path
          d="M8.8 12.2l2.2 2.2 4.4-4.6"
          stroke="currentColor"
          strokeWidth="1.9"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
    );
  }

  return (
    <svg className={className} viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <path
        d="M12 2.5L4 6v6.2c0 5 3.4 9.6 8 10.8 4.6-1.2 8-5.8 8-10.8V6l-8-3.5z"
        stroke="currentColor"
        strokeWidth="1.8"
        strokeLinejoin="round"
      />
      <circle cx="12" cy="12" r="3" stroke="currentColor" strokeWidth="1.6" />
    </svg>
  );
}

/**
 * Refresh icon for the Re-analyse button.
 */
function RefreshIcon({ spinning = false }) {
  return (
    <svg
      className={spinning ? 'icon icon-spin' : 'icon'}
      viewBox="0 0 24 24"
      fill="none"
      aria-hidden="true"
    >
      <path
        d="M20 12a8 8 0 1 1-2.34-5.66L20 8.5"
        stroke="currentColor"
        strokeWidth="1.8"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <path
        d="M20 4v4.5h-4.5"
        stroke="currentColor"
        strokeWidth="1.8"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

/**
 * Initial visible dashboard shell shown immediately on mount before/while
 * the Forge bridge context lookup and security analysis finish.
 */
function InitialAnalysisView({ issueKey }) {
  return (
    <div className="dashboard" aria-busy="true" aria-live="polite">
      <header className="card issue-header">
        <div className="issue-header-top">
          <div className="issue-identity">
            <span className="issue-key">{issueKey || 'Jira Issue'}</span>
            <span className="meta-pill meta-status">
              <span className="meta-label">Triage:</span> Connecting to Jira…
            </span>
          </div>
          <span className="meta-pill">
            <RefreshIcon spinning />
            <span>Analysing…</span>
          </span>
        </div>
        <h1 className="issue-summary">Security Triage Agent</h1>
      </header>

      <section className="card triage-banner urgency-low" aria-label="Security analysis status">
        <div className="triage-banner-grid">
          <div className="classification-block">
            <div className="section-eyebrow">Security classification</div>
            <div className="skeleton skeleton-badge" />
          </div>
          <div className="urgency-block">
            <div className="section-eyebrow">Security urgency</div>
            <div className="skeleton skeleton-badge" />
          </div>
        </div>
        <div className="explanation-box">
          <h2 className="sub-heading">Classification explanation</h2>
          <p className="explanation-text">
            Evaluating issue summary and description for security indicators…
          </p>
        </div>
      </section>
    </div>
  );
}

/**
 * Main Security Triage dashboard component for the Jira Issue Panel.
 */
export default function App() {
  const [analysis, setAnalysis] = useState(null);
  const [contextIssueKey, setContextIssueKey] = useState('');
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [errorMessage, setErrorMessage] = useState('');

  // Track mounted state, active issue key, and request sequence to prevent stale results
  // from overwriting newer issues when Jira navigates between issues in its SPA.
  const mountedRef = useRef(true);
  const currentIssueRef = useRef('');
  const inFlightIssueRef = useRef('');
  const activeRequestIdRef = useRef(0);
  const hasAnalysisRef = useRef(false);
  const bridgePromiseRef = useRef(null);

  hasAnalysisRef.current = Boolean(analysis);

  /**
   * Lazily loads `@forge/bridge` after confirming `globalThis.__bridge` exists,
   * caching the import promise across context checks and invocations.
   */
  const loadBridge = useCallback(async () => {
    if (!globalThis.__bridge || typeof globalThis.__bridge.callBridge !== 'function') {
      throw new Error(
        'Forge Custom UI bridge (globalThis.__bridge) is unavailable. Confirm the panel is loaded inside Jira and *.cdn.prod.atlassian-dev.net is reachable.'
      );
    }

    if (!bridgePromiseRef.current) {
      bridgePromiseRef.current = import('@forge/bridge');
    }

    const bridge = await bridgePromiseRef.current;
    bridge.view.theme.enable().catch(() => {});
    return bridge;
  }, []);

  /**
   * Invokes the backend `analyseIssue` resolver for a specific Jira issue key/ID
   * and discards any response if the user has already navigated to another issue.
   */
  const runTriageForIssue = useCallback(async (targetIssueKey, { isRefresh = false } = {}) => {
    const normalizedKey = typeof targetIssueKey === 'string' ? targetIssueKey.trim() : '';

    // Prevent duplicate concurrent requests for the exact same issue.
    if (inFlightIssueRef.current && inFlightIssueRef.current === normalizedKey) {
      return;
    }

    inFlightIssueRef.current = normalizedKey || '__pending__';
    const requestId = ++activeRequestIdRef.current;

    if (isRefresh) {
      setRefreshing(true);
    } else {
      setLoading(true);
      // Clear stale results from any previously opened issue immediately.
      setAnalysis(prev => (prev && normalizedKey && prev.issueKey === normalizedKey ? prev : null));
    }
    setErrorMessage('');

    let timeoutId;
    try {
      const { invoke } = await loadBridge();

      const timeoutPromise = new Promise((_, reject) => {
        timeoutId = setTimeout(() => {
          reject(new Error('Security triage request timed out. Please retry.'));
        }, 15000);
      });

      const payload = normalizedKey ? { issueKey: normalizedKey } : undefined;
      const data = await Promise.race([invoke('analyseIssue', payload), timeoutPromise]);

      // Ignore late responses if the component unmounted, a newer request ran,
      // or the user navigated to a different Jira issue while this request was in flight.
      if (!mountedRef.current || requestId !== activeRequestIdRef.current) {
        return;
      }
      if (normalizedKey && currentIssueRef.current && currentIssueRef.current !== normalizedKey) {
        return;
      }

      if (!data || !data.issueKey) {
        setAnalysis(null);
      } else {
        currentIssueRef.current = data.issueKey;
        setContextIssueKey(data.issueKey);
        setAnalysis(data);
      }
    } catch (err) {
      if (mountedRef.current && requestId === activeRequestIdRef.current) {
        setErrorMessage(err?.message || 'An unexpected error occurred while running security triage.');
      }
    } finally {
      if (timeoutId) {
        clearTimeout(timeoutId);
      }
      if (requestId === activeRequestIdRef.current) {
        inFlightIssueRef.current = '';
        if (mountedRef.current) {
          setLoading(false);
          setRefreshing(false);
        }
      }
    }
  }, [loadBridge]);

  /**
   * Queries Jira's live Custom UI host context via `view.getContext()`.
   * When the opened issue changes (e.g. KAN-1 -> KAN-4), immediately resets stale state
   * and updates `contextIssueKey` so the reactive effect triggers a fresh triage run.
   */
  const syncActiveIssueContext = useCallback(async ({ forceReanalyseIfSame = false } = {}) => {
    try {
      const { view } = await loadBridge();
      const ctx = await view.getContext();
      if (!mountedRef.current) {
        return;
      }

      const liveIssueKey = extractIssueIdentifier(ctx);
      if (!liveIssueKey) {
        // Fall back to invoking without an explicit key so the backend error state surfaces clearly.
        if (!currentIssueRef.current) {
          runTriageForIssue('', { isRefresh: false });
        }
        return;
      }

      if (liveIssueKey !== currentIssueRef.current) {
        currentIssueRef.current = liveIssueKey;
        inFlightIssueRef.current = '';
        setAnalysis(null);
        setErrorMessage('');
        setLoading(true);
        setContextIssueKey(liveIssueKey);
      } else if (forceReanalyseIfSame) {
        runTriageForIssue(liveIssueKey, { isRefresh: hasAnalysisRef.current });
      }
    } catch (err) {
      if (mountedRef.current && !currentIssueRef.current) {
        setErrorMessage(err?.message || 'Unable to connect to Jira context.');
        setLoading(false);
      }
    }
  }, [loadBridge, runTriageForIssue]);

  // Trigger fresh security analysis whenever the active Jira issue key changes.
  useEffect(() => {
    if (!contextIssueKey) {
      return;
    }
    runTriageForIssue(contextIssueKey, { isRefresh: false });
  }, [contextIssueKey, runTriageForIssue]);

  // Subscribe to Jira issue updates and re-check host context across SPA navigation
  // (e.g. when Jira reuses the issue panel iframe across KAN-1 -> KAN-4).
  useEffect(() => {
    mountedRef.current = true;
    let issueChangedSubscription = null;
    let disposed = false;

    syncActiveIssueContext();

    loadBridge()
      .then(({ events }) => {
        if (disposed || !events?.on) {
          return null;
        }
        return events.on('JIRA_ISSUE_CHANGED', () => {
          syncActiveIssueContext({ forceReanalyseIfSame: true });
        });
      })
      .then(sub => {
        if (disposed) {
          sub?.unsubscribe?.();
        } else {
          issueChangedSubscription = sub || null;
        }
      })
      .catch(() => {});

    const handleVisibilityOrFocus = () => {
      if (document.visibilityState === 'visible') {
        syncActiveIssueContext();
      }
    };

    window.addEventListener('focus', handleVisibilityOrFocus);
    document.addEventListener('visibilitychange', handleVisibilityOrFocus);

    const pollIntervalId = setInterval(() => {
      if (document.visibilityState === 'visible') {
        syncActiveIssueContext();
      }
    }, CONTEXT_POLL_INTERVAL_MS);

    return () => {
      disposed = true;
      mountedRef.current = false;
      window.removeEventListener('focus', handleVisibilityOrFocus);
      document.removeEventListener('visibilitychange', handleVisibilityOrFocus);
      clearInterval(pollIntervalId);
      issueChangedSubscription?.unsubscribe?.();
    };
  }, [loadBridge, syncActiveIssueContext]);

  /**
   * Manual refresh / retry handler that always re-checks the current Jira issue context first.
   */
  const handleRetryOrRefresh = useCallback(async ({ isRefresh = false } = {}) => {
    try {
      const { view } = await loadBridge();
      const ctx = await view.getContext();
      const liveIssueKey = extractIssueIdentifier(ctx);

      if (liveIssueKey && liveIssueKey !== currentIssueRef.current) {
        currentIssueRef.current = liveIssueKey;
        inFlightIssueRef.current = '';
        setAnalysis(null);
        setErrorMessage('');
        setLoading(true);
        setContextIssueKey(liveIssueKey);
        return;
      }

      const targetKey = liveIssueKey || currentIssueRef.current;
      await runTriageForIssue(targetKey, { isRefresh });
    } catch (err) {
      if (mountedRef.current) {
        setErrorMessage(err?.message || 'An unexpected error occurred while running security triage.');
        setLoading(false);
        setRefreshing(false);
      }
    }
  }, [loadBridge, runTriageForIssue]);

  // 1. Initial Loading State (visibly renders panel shell before analysis completes)
  if (loading) {
    return (
      <main className="panel-shell">
        <InitialAnalysisView issueKey={contextIssueKey} />
      </main>
    );
  }

  // 2. Error State (when no cached analysis is available yet)
  if (errorMessage && !analysis) {
    return (
      <main className="panel-shell">
        <section className="card state-card state-error" role="alert">
          <div className="state-icon error-tone">
            <ShieldIcon variant="alert" className="icon-lg" />
          </div>
          <div className="state-content">
            <h1 className="state-title">Security triage unavailable</h1>
            <p className="state-description">
              {errorMessage}
              {contextIssueKey ? ` (Issue: ${contextIssueKey})` : ''}
            </p>
            <p className="state-hint">
              Confirm you have Jira permission to view this issue and try again.
            </p>
            <div className="state-actions">
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => handleRetryOrRefresh({ isRefresh: false })}
              >
                <RefreshIcon />
                <span>Retry analysis</span>
              </button>
            </div>
          </div>
        </section>
      </main>
    );
  }

  // 3. Empty Result State (resolver returned nothing usable without throwing)
  if (!analysis) {
    return (
      <main className="panel-shell">
        <section className="card state-card">
          <div className="state-icon neutral-tone">
            <ShieldIcon variant="neutral" className="icon-lg" />
          </div>
          <div className="state-content">
            <h1 className="state-title">No issue analysis available</h1>
            <p className="state-description">
              Open a Jira issue to inspect its summary and description for security indicators.
            </p>
            <div className="state-actions">
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => handleRetryOrRefresh({ isRefresh: false })}
              >
                <RefreshIcon />
                <span>Run triage</span>
              </button>
            </div>
          </div>
        </section>
      </main>
    );
  }

  // Normalize fields returned by the backend resolver so rendering stays defensive.
  const urgency = URGENCY_META[analysis.urgency] ? analysis.urgency : 'Low';
  const urgencyMeta = URGENCY_META[urgency];
  const matchedKeywords = Array.isArray(analysis.matchedKeywords) ? analysis.matchedKeywords : [];
  const recommendedActions = Array.isArray(analysis.recommendedActions) ? analysis.recommendedActions : [];
  const isSecurityRelated = Boolean(analysis.isSecurityRelated);

  return (
    <main className="panel-shell">
      <div className="dashboard">
        {/* Inline recovery banner if a manual refresh fails while previous results remain visible */}
        {errorMessage && (
          <div className="inline-alert" role="alert">
            <span>Refresh failed: {errorMessage}</span>
            <button
              type="button"
              className="btn btn-subtle btn-sm"
              onClick={() => handleRetryOrRefresh({ isRefresh: true })}
              disabled={refreshing}
            >
              Retry
            </button>
          </div>
        )}

        {/* Section 1: Jira Issue Identity & Metadata */}
        <header className="card issue-header">
          <div className="issue-header-top">
            <div className="issue-identity">
              <span className="issue-key">{analysis.issueKey}</span>
              <span className="meta-pill meta-status" title="Jira issue status">
                <span className="meta-label">Status:</span> {analysis.status || 'Unknown'}
              </span>
              <span className="meta-pill meta-priority" title="Jira issue priority">
                <span className="meta-label">Priority:</span> {analysis.priority || 'Not set'}
              </span>
            </div>

            <button
              type="button"
              className="btn btn-subtle"
              onClick={() => handleRetryOrRefresh({ isRefresh: true })}
              disabled={refreshing}
              aria-busy={refreshing}
            >
              <RefreshIcon spinning={refreshing} />
              <span>{refreshing ? 'Analysing…' : 'Re-analyse'}</span>
            </button>
          </div>

          <h1 className="issue-summary">{analysis.summary}</h1>
        </header>

        {/* Section 2: Security Classification, Urgency Indicator & Explanation */}
        <section
          className={`card triage-banner ${urgencyMeta.className}`}
          aria-labelledby="triage-classification-heading"
        >
          <div className="triage-banner-grid">
            <div className="classification-block">
              <div className="section-eyebrow" id="triage-classification-heading">
                Security classification
              </div>
              <div className="classification-status">
                <span className={`classification-badge ${isSecurityRelated ? 'badge-flagged' : 'badge-clear'}`}>
                  <ShieldIcon variant={isSecurityRelated ? 'alert' : 'check'} />
                  <span>{isSecurityRelated ? 'Security-Related' : 'Not Security-Related'}</span>
                </span>
              </div>
            </div>

            <div className="urgency-block">
              <div className="section-eyebrow">Security urgency</div>
              <div className="urgency-display">
                <span className={`urgency-badge ${urgencyMeta.className}`}>
                  <span className="urgency-dot" aria-hidden="true" />
                  <span>{urgency}</span>
                </span>
                <div
                  className="severity-meter"
                  role="img"
                  aria-label={`Urgency level ${urgencyMeta.level} of 4: ${urgency}`}
                >
                  {[1, 2, 3, 4].map(step => (
                    <span
                      key={step}
                      className={`severity-segment ${step <= urgencyMeta.level ? 'active' : ''}`}
                    />
                  ))}
                </div>
              </div>
              <div className="urgency-caption">{urgencyMeta.description}</div>
            </div>
          </div>

          <div className="explanation-box">
            <h2 className="sub-heading">Classification explanation</h2>
            <p className="explanation-text">
              {analysis.explanation || 'No classification explanation provided.'}
            </p>
          </div>
        </section>

        {/* Section 3: Detected Keywords & Recommended Actions */}
        <div className="grid-two">
          <section className="card detail-card" aria-labelledby="keywords-heading">
            <div className="card-header-row">
              <h2 className="card-title" id="keywords-heading">
                Detected security keywords
              </h2>
              <span className="count-badge">{matchedKeywords.length}</span>
            </div>

            {matchedKeywords.length > 0 ? (
              <ul className="keyword-list" aria-label="Matched security keywords">
                {matchedKeywords.map(keyword => (
                  <li key={keyword} className="keyword-chip">
                    {keyword}
                  </li>
                ))}
              </ul>
            ) : (
              <p className="muted-empty">
                No recognised security keywords were detected in the issue summary or description.
              </p>
            )}
          </section>

          <section className="card detail-card" aria-labelledby="actions-heading">
            <div className="card-header-row">
              <h2 className="card-title" id="actions-heading">
                Recommended security actions
              </h2>
              <span className="count-badge">{recommendedActions.length}</span>
            </div>

            {recommendedActions.length > 0 ? (
              <ol className="action-list">
                {recommendedActions.map((action, index) => (
                  <li key={`${index}-${action}`} className="action-item">
                    <span className="action-step" aria-hidden="true">
                      {index + 1}
                    </span>
                    <span className="action-text">{action}</span>
                  </li>
                ))}
              </ol>
            ) : (
              <p className="muted-empty">No recommended actions returned for this issue.</p>
            )}
          </section>
        </div>
      </div>
    </main>
  );
}
