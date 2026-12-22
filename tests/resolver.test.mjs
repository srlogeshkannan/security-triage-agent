import test from 'node:test';
import assert from 'node:assert/strict';
import { createAnalyseIssueHandler } from '../src/resolvers/analyse-issue-handler.js';

test('analyseIssue handler analyses the issue from context.extension.issue.key', async () => {
    let requestedPath = null;
    const handler = createAnalyseIssueHandler(async (path) => {
        requestedPath = path;
        return {
            ok: true,
            status: 200,
            json: async () => ({
                key: 'KAN-1',
                fields: {
                    summary: 'SQL injection in login endpoint',
                    description: 'Concatenated query parameter allows SQLi.',
                    status: { name: 'In Progress' },
                    priority: { name: 'High' }
                }
            })
        };
    });

    const result = await handler({
        context: { extension: { issue: { key: 'KAN-1' } } }
    });

    assert.ok(requestedPath);
    assert.equal(result.issueKey, 'KAN-1');
    assert.equal(result.summary, 'SQL injection in login endpoint');
    assert.equal(result.status, 'In Progress');
    assert.equal(result.priority, 'High');
    assert.equal(result.isSecurityRelated, true);
    assert.equal(result.urgency, 'High');
    assert.ok(result.matchedKeywords.includes('sql injection'));
});

test('analyseIssue handler falls back to numeric issue id when key is absent', async () => {
    const handler = createAnalyseIssueHandler(async () => ({
        ok: true,
        status: 200,
        json: async () => ({
            key: 'KAN-42',
            fields: {
                summary: 'Update icon spacing',
                description: null,
                status: null,
                priority: null
            }
        })
    }));

    const result = await handler({
        context: { extension: { issue: { id: '10042' } } }
    });

    assert.equal(result.issueKey, 'KAN-42');
    assert.equal(result.status, 'Unknown');
    assert.equal(result.priority, 'Not set');
    assert.equal(result.isSecurityRelated, false);
    assert.equal(result.urgency, 'Low');
});

test('analyseIssue handler rejects missing or malformed issue context without calling Jira', async () => {
    let called = false;
    const handler = createAnalyseIssueHandler(async () => {
        called = true;
        throw new Error('Should not be called');
    });

    await assert.rejects(
        () => handler({ context: { extension: {} } }),
        /Could not identify the current Jira issue/i
    );
    await assert.rejects(
        () => handler({ context: { extension: { issue: { key: '../evil/path' } } } }),
        /unexpected format/i
    );
    assert.equal(called, false);
});

test('analyseIssue handler surfaces clean errors for 403, 404, 429, network failures, and malformed payloads', async () => {
    const makeErrorHandler = (status) =>
        createAnalyseIssueHandler(async () => ({
            ok: false,
            status,
            json: async () => ({})
        }));

    await assert.rejects(
        () => makeErrorHandler(403)({ context: { extension: { issue: { key: 'KAN-1' } } } }),
        /permission.*403/i
    );
    await assert.rejects(
        () => makeErrorHandler(404)({ context: { extension: { issue: { key: 'KAN-1' } } } }),
        /not be found.*404/i
    );
    await assert.rejects(
        () => makeErrorHandler(429)({ context: { extension: { issue: { key: 'KAN-1' } } } }),
        /rate limit.*429/i
    );

    const networkFailHandler = createAnalyseIssueHandler(async () => {
        throw new Error('ECONNRESET');
    });
    await assert.rejects(
        () => networkFailHandler({ context: { extension: { issue: { key: 'KAN-1' } } } }),
        /Unable to reach Jira/i
    );

    const emptyPayloadHandler = createAnalyseIssueHandler(async () => ({
        ok: true,
        status: 200,
        json: async () => ({})
    }));
    await assert.rejects(
        () => emptyPayloadHandler({ context: { extension: { issue: { key: 'KAN-1' } } } }),
        /empty issue payload/i
    );
});

test('analyseIssue handler analyses KAN-1 vs KAN-4 accurately and honours live payload.issueKey over stale context', async () => {
    const issues = {
        'KAN-1': {
            key: 'KAN-1',
            fields: {
                summary: 'Create your first tasks',
                description: null,
                status: { name: 'To Do' },
                priority: { name: 'High' }
            }
        },
        'KAN-4': {
            key: 'KAN-4',
            fields: {
                summary: 'SQL Injection vulnerability in login API',
                description: 'Endpoint allows SQL injection and unauthorized access to user accounts.',
                status: { name: 'To Do' },
                priority: { name: 'High' }
            }
        }
    };

    const handler = createAnalyseIssueHandler(async (path) => {
        const match = String(path).match(/\/issue\/([^?]+)/);
        const key = match ? decodeURIComponent(match[1]) : '';
        return {
            ok: Boolean(issues[key]),
            status: issues[key] ? 200 : 404,
            json: async () => issues[key]
        };
    });

    // Normal task KAN-1 -> Not Security-Related, Low
    const kan1 = await handler({
        payload: { issueKey: 'KAN-1' },
        context: { extension: { issue: { key: 'KAN-1' } } }
    });
    assert.equal(kan1.issueKey, 'KAN-1');
    assert.equal(kan1.summary, 'Create your first tasks');
    assert.equal(kan1.isSecurityRelated, false);
    assert.equal(kan1.urgency, 'Low');

    // Navigating to KAN-4 even if Forge's iframe context still carries stale KAN-1
    const kan4 = await handler({
        payload: { issueKey: 'KAN-4' },
        context: { extension: { issue: { key: 'KAN-1' } } }
    });
    assert.equal(kan4.issueKey, 'KAN-4');
    assert.equal(kan4.summary, 'SQL Injection vulnerability in login API');
    assert.equal(kan4.isSecurityRelated, true);
    assert.equal(kan4.urgency, 'High');
    assert.ok(kan4.matchedKeywords.includes('sql injection'));
    assert.ok(kan4.matchedKeywords.includes('authorization / access control issue'));
});
