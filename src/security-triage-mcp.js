
import api, { route } from '@forge/api';

export async function getIssue(payload) {
    const { issueKey } = payload;

    if (!issueKey || !/^[A-Z][A-Z0-9_]*-\d+$/i.test(issueKey)) {
        return 'Invalid Jira issue key. Please provide a key such as SEC-101.';
    }

    const response = await api
        .asUser()
        .requestJira(
            route`/rest/api/3/issue/${issueKey}?fields=summary,status`
        );

    if (!response.ok) {
        return `Could not fetch issue ${issueKey}. HTTP status: ${response.status}.`;
    }

    const issue = await response.json();

    return {
        issueKey: issue.key,
        summary: issue.fields.summary,
        status: issue.fields.status.name
    };
}
