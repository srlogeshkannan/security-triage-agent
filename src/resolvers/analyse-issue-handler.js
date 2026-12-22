import { analyseSecurity } from './security-classifier.js';

// Jira issue keys (e.g. KAN-1, SEC_OPS-42) or numeric issue IDs (e.g. 10001).
const VALID_ISSUE_KEY_OR_ID = /^(?:[A-Z][A-Z0-9_]*-\d+|\d+)$/i;

/**
 * Maps Jira REST API HTTP status codes to clear, non-sensitive error messages.
 */
function buildJiraHttpErrorMessage(status) {
    if (status === 401) {
        return 'Authentication with Jira failed (HTTP 401). Please reload the page.';
    }
    if (status === 403) {
        return 'You do not have permission to view this Jira issue (HTTP 403).';
    }
    if (status === 404) {
        return 'The current Jira issue could not be found (HTTP 404).';
    }
    if (status === 429) {
        return 'Jira API rate limit reached (HTTP 429). Please wait a moment and retry.';
    }
    if (status >= 500) {
        return `Jira returned a server error (HTTP ${status}). Please retry shortly.`;
    }
    return `Failed to fetch Jira issue (HTTP ${status}).`;
}

/**
 * Creates the `analyseIssue` resolver handler with injectable Jira request and route helpers
 * so the handler can be unit-tested outside the Forge runtime.
 */
export function createAnalyseIssueHandler(requestJira, routeBuilder = (strings, ...values) =>
    strings.reduce((acc, str, idx) => acc + str + (idx < values.length ? encodeURIComponent(String(values[idx])) : ''), '')
) {
    if (typeof requestJira !== 'function') {
        throw new TypeError('requestJira must be a function');
    }

    return async ({ payload, context } = {}) => {
        // Prefer an explicit validated issue identifier from the frontend's live `view.getContext()`
        // when present so Jira SPA navigation across reused iframes always analyses the currently
        // opened issue, while falling back to Forge's `context.extension.issue`.
        // `api.asUser().requestJira(...)` enforces the viewing user's Jira permissions on the target issue.
        const rawPayloadIssue = payload?.issueKey ?? payload?.issueId;
        const rawContextIssue = context?.extension?.issue?.key ?? context?.extension?.issue?.id;
        const rawIssueKeyOrId = rawPayloadIssue ?? rawContextIssue;
        const issueKeyOrId =
            typeof rawIssueKeyOrId === 'string' || typeof rawIssueKeyOrId === 'number'
                ? String(rawIssueKeyOrId).trim()
                : '';

        if (!issueKeyOrId) {
            console.error('analyseIssue: missing issue key/id in payload and context.extension');
            throw new Error('Could not identify the current Jira issue from the panel context.');
        }

        if (!VALID_ISSUE_KEY_OR_ID.test(issueKeyOrId)) {
            console.error('analyseIssue: invalid issue key/id format in context.extension');
            throw new Error('The current Jira issue identifier has an unexpected format.');
        }

        let response;
        try {
            response = await requestJira(
                routeBuilder`/rest/api/3/issue/${issueKeyOrId}?fields=summary,description,status,priority`
            );
        } catch (err) {
            console.error('analyseIssue: Jira REST request failed:', err?.message || 'Unknown error');
            throw new Error('Unable to reach Jira to retrieve the current issue. Please retry.');
        }

        if (!response || !response.ok) {
            const status = response?.status ?? 500;
            console.error(`analyseIssue: Jira REST API returned HTTP ${status}`);
            throw new Error(buildJiraHttpErrorMessage(status));
        }

        let issue;
        try {
            issue = await response.json();
        } catch (err) {
            console.error('analyseIssue: failed to parse Jira issue JSON:', err?.message || 'Invalid JSON');
            throw new Error('Jira returned an unreadable issue response.');
        }

        if (!issue || typeof issue !== 'object' || !issue.fields || typeof issue.fields !== 'object') {
            console.error('analyseIssue: Jira returned an empty or malformed issue payload');
            throw new Error('Jira returned an empty issue payload.');
        }

        return {
            issueKey: typeof issue.key === 'string' && issue.key.trim() ? issue.key.trim() : issueKeyOrId,
            summary: typeof issue.fields.summary === 'string' && issue.fields.summary.trim()
                ? issue.fields.summary.trim()
                : 'Untitled issue',
            status: typeof issue.fields.status?.name === 'string' && issue.fields.status.name.trim()
                ? issue.fields.status.name.trim()
                : 'Unknown',
            priority: typeof issue.fields.priority?.name === 'string' && issue.fields.priority.name.trim()
                ? issue.fields.priority.name.trim()
                : 'Not set',
            ...analyseSecurity(issue)
        };
    };
}
