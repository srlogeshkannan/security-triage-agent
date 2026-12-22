import test from 'node:test';
import assert from 'node:assert/strict';
import { analyseSecurity, extractText } from '../src/resolvers/security-classifier.js';

function makeIssue(summary, description) {
    return {
        key: 'SEC-100',
        fields: {
            summary,
            description
        }
    };
}

test('detects SQL injection variants with High urgency and SQL-specific actions', () => {
    const result = analyseSecurity(
        makeIssue(
            'SQL injection in customer search endpoint',
            'User input is concatenated directly into a WHERE clause allowing UNION SELECT extraction.'
        )
    );
    assert.equal(result.isSecurityRelated, true);
    assert.equal(result.urgency, 'High');
    assert.ok(result.matchedKeywords.includes('sql injection'));
    assert.ok(result.recommendedActions.some(a => /parameterized queries|prepared statements/i.test(a)));

    const blindSqli = analyseSecurity(
        makeIssue('Blind SQL-injection on order lookup', 'Time-based SQL behavior confirmed.')
    );
    assert.equal(blindSqli.isSecurityRelated, true);
    assert.equal(blindSqli.urgency, 'High');
    assert.ok(blindSqli.matchedKeywords.includes('sql injection'));
});

test('detects XSS and HTML injection with High urgency and XSS-specific actions', () => {
    const result = analyseSecurity(
        makeIssue(
            'Stored XSS in comment preview',
            'Unescaped HTML allows cross-site scripting payload execution when viewing tickets.'
        )
    );
    assert.equal(result.isSecurityRelated, true);
    assert.equal(result.urgency, 'High');
    assert.ok(result.matchedKeywords.includes('cross-site scripting (xss)'));
    assert.ok(result.recommendedActions.some(a => /output encoding|sanitize|csp/i.test(a)));

    const htmlInjection = analyseSecurity(
        makeIssue('HTML injection via dangerouslySetInnerHTML', 'Untrusted input rendered with XSS exploit payload.')
    );
    assert.equal(htmlInjection.isSecurityRelated, true);
    assert.equal(htmlInjection.urgency, 'High');
    assert.ok(htmlInjection.matchedKeywords.includes('cross-site scripting (xss)'));
});

test('detects Ransomware with Critical urgency and immediate containment actions', () => {
    const result = analyseSecurity(
        makeIssue(
            'Ransomware infection reported on build server',
            'Multiple files encrypted by attacker and a ransom note was dropped on disk.'
        )
    );
    assert.equal(result.isSecurityRelated, true);
    assert.equal(result.urgency, 'Critical');
    assert.ok(result.matchedKeywords.includes('ransomware'));
    assert.ok(result.recommendedActions.some(a => /isolate/i.test(a)));
    assert.ok(result.recommendedActions.some(a => /backups/i.test(a)));
});

test('detects Credential leakage / exposed secrets across word orders and plurals', () => {
    const basic = analyseSecurity(
        makeIssue(
            'Exposed API key and hardcoded password found in config',
            'A production AWS access key and bearer token leak were spotted in build logs.'
        )
    );
    assert.equal(basic.isSecurityRelated, true);
    assert.equal(basic.urgency, 'High');
    assert.ok(basic.matchedKeywords.includes('credential leak / exposed secrets'));
    assert.ok(basic.recommendedActions.some(a => /revoke and rotate/i.test(a)));

    // Reversed word order: "token exposed" / "API key leaked"
    const reversedOrder = analyseSecurity(
        makeIssue('Production token exposed in browser logs', 'API key leaked in public build output.')
    );
    assert.equal(reversedOrder.isSecurityRelated, true);
    assert.equal(reversedOrder.urgency, 'High');
    assert.ok(reversedOrder.matchedKeywords.includes('credential leak / exposed secrets'));

    // Plural forms: "Plaintext passwords" / "Stolen credentials"
    const plurals = analyseSecurity(
        makeIssue('Plaintext passwords stored in legacy table', 'Stolen credentials were also reported.')
    );
    assert.equal(plurals.isSecurityRelated, true);
    assert.equal(plurals.urgency, 'High');
    assert.ok(plurals.matchedKeywords.includes('credential leak / exposed secrets'));
});

test('detects IDOR, BOLA, and unauthorized access flaws with High urgency', () => {
    const idor = analyseSecurity(
        makeIssue(
            'IDOR allows unauthorized access to other tenant invoices',
            'Missing authorization check on GET /api/invoices/{id}.'
        )
    );
    assert.equal(idor.isSecurityRelated, true);
    assert.equal(idor.urgency, 'High');
    assert.ok(idor.matchedKeywords.includes('authorization / access control issue'));
    assert.ok(idor.recommendedActions.some(a => /authorization checks/i.test(a)));

    const missingPerm = analyseSecurity(
        makeIssue('BOLA / missing permission check in export endpoint', 'Allows cross-tenant data access.')
    );
    assert.equal(missingPerm.isSecurityRelated, true);
    assert.equal(missingPerm.urgency, 'High');
    assert.ok(missingPerm.matchedKeywords.includes('authorization / access control issue'));
});

test('detects Authentication flaws including unauthenticated access, JWT forgery, and missing MFA', () => {
    const unauth = analyseSecurity(
        makeIssue('Unauthenticated access to admin metrics endpoint', 'Expired tokens still accepted after logout.')
    );
    assert.equal(unauth.isSecurityRelated, true);
    assert.equal(unauth.urgency, 'High');
    assert.ok(unauth.matchedKeywords.includes('authentication vulnerability'));
    assert.ok(unauth.recommendedActions.some(a => /authentication flow|token signature/i.test(a)));

    const jwtBypass = analyseSecurity(
        makeIssue('JWT none algorithm authentication bypass', 'Attackers can forge admin sessions.')
    );
    assert.equal(jwtBypass.isSecurityRelated, true);
    assert.equal(jwtBypass.urgency, 'High');
    assert.ok(jwtBypass.matchedKeywords.includes('authentication vulnerability'));
});

test('detects Privilege escalation with High urgency and role-audit actions', () => {
    const result = analyseSecurity(
        makeIssue(
            'Privilege escalation from viewer role to admin',
            'Standard users can escalate to admin via the role update API.'
        )
    );
    assert.equal(result.isSecurityRelated, true);
    assert.equal(result.urgency, 'High');
    assert.ok(result.matchedKeywords.includes('privilege escalation'));
    assert.ok(result.recommendedActions.some(a => /role assignment|permission boundaries/i.test(a)));
});

test('detects CSRF, SSRF, RCE/SSTI, Malware, Phishing, and Data breaches vs Data leaks accurately', () => {
    const csrf = analyseSecurity(makeIssue('Missing anti-CSRF check on profile update', 'CSRF token is not validated.'));
    assert.equal(csrf.isSecurityRelated, true);
    assert.equal(csrf.urgency, 'Medium');
    assert.ok(csrf.matchedKeywords.includes('csrf'));
    assert.ok(csrf.recommendedActions.some(a => /anti-csrf/i.test(a)));

    const ssrf = analyseSecurity(makeIssue('SSRF via webhook URL fetcher', 'Allows fetching http://169.254.169.254 cloud metadata endpoint.'));
    assert.equal(ssrf.isSecurityRelated, true);
    assert.equal(ssrf.urgency, 'High');
    assert.ok(ssrf.matchedKeywords.includes('ssrf'));
    assert.ok(ssrf.recommendedActions.some(a => /169\.254\.169\.254/i.test(a)));

    const rce = analyseSecurity(makeIssue('RCE via OS command injection', 'Allows remote code execution on worker nodes.'));
    assert.equal(rce.isSecurityRelated, true);
    assert.equal(rce.urgency, 'Critical');
    assert.ok(rce.matchedKeywords.includes('remote code execution'));

    const ssti = analyseSecurity(makeIssue('SSTI template vulnerability in PDF generator', 'Server-side template injection leads to arbitrary command execution.'));
    assert.equal(ssti.isSecurityRelated, true);
    assert.equal(ssti.urgency, 'Critical');
    assert.ok(ssti.matchedKeywords.includes('remote code execution'));

    const malware = analyseSecurity(makeIssue('Malware trojan detected in dependency', 'Malicious package with backdoor payload flagged.'));
    assert.equal(malware.isSecurityRelated, true);
    assert.equal(malware.urgency, 'High');
    assert.ok(malware.matchedKeywords.includes('malware'));

    const phishing = analyseSecurity(makeIssue('Phishing campaign targeting support staff', 'Spoofed login page sent via email.'));
    assert.equal(phishing.isSecurityRelated, true);
    assert.equal(phishing.urgency, 'Medium');
    assert.ok(phishing.matchedKeywords.includes('phishing'));

    const breach = analyseSecurity(makeIssue('Confirmed data breach in staging export', 'Customer data exposed via publicly accessible S3 bucket.'));
    assert.equal(breach.isSecurityRelated, true);
    assert.equal(breach.urgency, 'Critical');
    assert.ok(breach.matchedKeywords.includes('data breach'));

    // Unconfirmed/generic data leak without breach/PII escalation should be High rather than Critical.
    const unconfirmedLeak = analyseSecurity(makeIssue('Potential data leak in debug endpoint', 'Internal headers returned in response.'));
    assert.equal(unconfirmedLeak.isSecurityRelated, true);
    assert.equal(unconfirmedLeak.urgency, 'High');
    assert.ok(unconfirmedLeak.matchedKeywords.includes('data leak'));
});

test('escalates to Critical on CVSS >= 9.0 or active exploitation', () => {
    const cvssCritical = analyseSecurity(
        makeIssue('XSS vulnerability in header component', 'Rated CVSS score: 9.4 by security audit.')
    );
    assert.equal(cvssCritical.isSecurityRelated, true);
    assert.equal(cvssCritical.urgency, 'Critical');
});

test('avoids false positives on benign Jira tasks mentioning security terms without vulnerabilities', () => {
    const cases = [
        makeIssue('Update dashboard chart padding and footer alignment', 'Ensure spacing looks consistent on 1280px screens.'),
        makeIssue('Optimize database resource allocation for reports', 'Reduce memory usage when exporting monthly charts.'),
        makeIssue('Memory leak in background queue worker', 'Investigate gradual heap growth over 24 hours.'),
        makeIssue('Update password field placeholder text and authentication button colour', 'Also rename the encryption toggle label in user preferences.'),
        makeIssue('Security team requested review of weak button contrast', 'Adjust text colour on secondary buttons for WCAG AA compliance.'),
        makeIssue('Improve security audit logging for broken link checker', 'Record HTTP status codes when external links return 404.')
    ];

    for (const issue of cases) {
        const result = analyseSecurity(issue);
        assert.equal(result.isSecurityRelated, false, `Expected false positive guard for: ${issue.fields.summary}`);
        assert.equal(result.urgency, 'Low', `Expected Low urgency for: ${issue.fields.summary}`);
        assert.deepEqual(result.matchedKeywords, []);
    }
});

test('handles negated, false-positive, documentation, and unit-test cases as Low urgency', () => {
    const negatedCases = [
        makeIssue('False positive: scanner flagged XSS in unit test fixture', 'Verified not vulnerable; documentation only update.'),
        makeIssue('Confirm SQL injection is not exploitable in report builder', 'Reviewed parameterized layer; marked not vulnerable.'),
        makeIssue('Update security documentation for XSS guidelines', 'Clarify React escaping rules for onboarding engineers.'),
        makeIssue('Write unit tests for SQL injection input validator', 'Cover edge-case quotes in test suite.'),
        makeIssue('Security awareness training: phishing simulation results', 'Quarterly phishing simulation metrics summary.')
    ];

    for (const issue of negatedCases) {
        const result = analyseSecurity(issue);
        assert.equal(result.isSecurityRelated, false, `Expected Low/benign classification for: ${issue.fields.summary}`);
        assert.equal(result.urgency, 'Low', `Expected Low urgency for: ${issue.fields.summary}`);
    }

    // Active exploitation overrides benign/documentation phrasing if live attack is reported.
    const liveOverride = analyseSecurity(
        makeIssue('Active exploitation of SQL injection in auth API', 'Update documentation only after incident containment.')
    );
    assert.equal(liveOverride.isSecurityRelated, true);
    assert.equal(liveOverride.urgency, 'Critical');
});

test('handles multiple vulnerabilities in one issue with balanced recommendations across categories', () => {
    const result = analyseSecurity(
        makeIssue(
            'SQL injection, XSS, and privilege escalation with active exploitation',
            'Attackers are actively exploiting stored XSS and SQL injection leading to privilege escalation and credential leakage.'
        )
    );

    assert.equal(result.isSecurityRelated, true);
    assert.equal(result.urgency, 'Critical');
    assert.ok(result.matchedKeywords.includes('sql injection'));
    assert.ok(result.matchedKeywords.includes('cross-site scripting (xss)'));
    assert.ok(result.matchedKeywords.includes('privilege escalation'));
    assert.ok(result.matchedKeywords.includes('credential leak / exposed secrets'));
    assert.ok(result.recommendedActions.length >= 4 && result.recommendedActions.length <= 6);
    assert.match(result.explanation, /active exploitation/i);

    // Round-robin selection ensures remediation steps appear for multiple distinct threats.
    assert.ok(result.recommendedActions.some(a => /parameterized queries/i.test(a)));
    assert.ok(result.recommendedActions.some(a => /output encoding/i.test(a)));
    assert.ok(result.recommendedActions.some(a => /role assignment/i.test(a)));
    assert.ok(result.recommendedActions.some(a => /revoke and rotate/i.test(a)));
});

test('handles empty, malformed, deeply nested, null-prototype, and complex ADF Jira descriptions', () => {
    assert.equal(analyseSecurity(makeIssue('Update button label', null)).urgency, 'Low');
    assert.equal(analyseSecurity(makeIssue('', undefined)).urgency, 'Low');
    assert.equal(analyseSecurity(makeIssue('Check logs', 12345)).urgency, 'Low');
    assert.equal(analyseSecurity(makeIssue('Check logs', true)).urgency, 'Low');
    assert.equal(analyseSecurity(makeIssue('Check logs', Number.NaN)).urgency, 'Low');
    assert.equal(analyseSecurity({}).urgency, 'Low');

    // Malformed ADF nodes should not throw
    const malformedAdf = { type: 'doc', content: 'Unexpected SQL injection string in content' };
    const malformedResult = analyseSecurity(makeIssue('Malformed ADF payload', malformedAdf));
    assert.equal(malformedResult.isSecurityRelated, true);
    assert.equal(malformedResult.urgency, 'High');

    // Null-prototype object
    const nullProto = Object.create(null);
    nullProto.note = 'Hardcoded API key exposed in script';
    assert.equal(analyseSecurity(makeIssue('Config cleanup', nullProto)).isSecurityRelated, true);

    // Deeply nested object beyond MAX_EXTRACT_DEPTH must not stack overflow
    let deep = { text: 'End' };
    for (let i = 0; i < 80; i++) {
        deep = { nested: deep };
    }
    assert.doesNotThrow(() => extractText(deep));

    // Rich ADF with table, codeBlock, inlineCard, and status nodes
    const richAdf = {
        type: 'doc',
        version: 1,
        content: [
            {
                type: 'paragraph',
                attrs: { localId: 'abc-123' },
                content: [
                    { type: 'text', text: 'Detected SSRF targeting' },
                    { type: 'inlineCard', attrs: { url: 'http://169.254.169.254/latest/meta-data' } }
                ]
            },
            {
                type: 'table',
                content: [
                    {
                        type: 'tableRow',
                        content: [
                            {
                                type: 'tableCell',
                                content: [
                                    { type: 'paragraph', content: [{ type: 'status', attrs: { text: 'Affected' } }] }
                                ]
                            }
                        ]
                    }
                ]
            },
            {
                type: 'codeBlock',
                attrs: { language: 'sql' },
                content: [{ type: 'text', text: 'GET http://169.254.169.254/latest/meta-data/' }]
            }
        ]
    };

    const extracted = extractText(richAdf);
    assert.match(extracted, /Detected SSRF targeting/);
    assert.match(extracted, /169\.254\.169\.254/);
    assert.match(extracted, /Affected/);
    assert.doesNotMatch(extracted, /\bparagraph\b|\btableRow\b|\babc-123\b/);

    const adfResult = analyseSecurity(makeIssue('Outbound fetcher issue', richAdf));
    assert.equal(adfResult.isSecurityRelated, true);
    assert.equal(adfResult.urgency, 'High');
    assert.ok(adfResult.matchedKeywords.includes('ssrf'));

    // Circular object should not throw Maximum call stack size exceeded
    const cyclic = { note: 'XSS payload found' };
    cyclic.self = cyclic;
    assert.doesNotThrow(() => extractText(cyclic));
    assert.match(extractText(cyclic), /XSS payload found/);
});
