// Import Forge's Resolver helper to define backend functions callable from the Custom UI frontend,
// and the Forge API client to call Jira REST APIs on behalf of the current user.
import Resolver from '@forge/resolver';
import api, { route } from '@forge/api';
import { createAnalyseIssueHandler } from './analyse-issue-handler.js';

const resolver = new Resolver();

// Register the `analyseIssue` resolver using `.asUser()` so Jira enforces the viewing
// user's own permissions alongside the app's `read:jira-work` scope.
resolver.define(
    'analyseIssue',
    createAnalyseIssueHandler((path) => api.asUser().requestJira(path), route)
);

// Export the resolver definitions handler referenced by `src/security-triage-panel.js`.
export const handler = resolver.getDefinitions();
