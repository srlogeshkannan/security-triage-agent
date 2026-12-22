/**
 * Rule-based, zero-cost security triage classifier for Jira issues.
 *
 * Designed for Atlassian Jira Cloud REST API v3 payloads (where `description`
 * may be Atlassian Document Format JSON, a plain string, nested structures, or null).
 * Avoids paid APIs or external services and minimizes false positives by combining
 * word-boundary threat patterns with contextual risk indicators and benign-context checks.
 */

// Mapping of severity levels to numeric rank so rules can cleanly pick the highest severity.
const SEVERITY_RANK = {
    Low: 1,
    Medium: 2,
    High: 3,
    Critical: 4
};

// Maximum recursion depth when walking malformed or deeply nested description payloads.
const MAX_EXTRACT_DEPTH = 50;

// Keys in Jira Atlassian Document Format (ADF) objects that hold structural metadata
// rather than user-authored text and should not be treated as issue content.
const ADF_IGNORED_KEYS = new Set([
    'type', 'version', 'localId', 'marks', 'attrs', 'language', 'layout', 'collection'
]);

// Patterns indicating active exploitation or confirmed live security impact.
const ACTIVE_EXPLOIT_PATTERN = /\b(active(?:ly)?\s+exploit(?:ation|ed)|in\s+the\s+wild|ongoing\s+attack|under\s+attack|live\s+incident|production\s+compromise|zero[- ]day\s+exploit(?:ed)?|0[- ]day)\b/i;

// Context words showing that a generic security term (e.g. "password", "authentication",
// "encryption") is describing a flaw, exposure, or incident rather than ordinary UI/feature work.
const RISK_CONTEXT_PATTERN = /\b(vulnerab(?:le|ility|ilities)|exploit(?:ed|able|ation)?|breach(?:ed)?|leak(?:ed|age|ing)?|expos(?:ed|ure)|bypass(?:ed|ing)?|inject(?:ed|ion)?|escalat(?:e|ed|ing|ion)|hijack(?:ed|ing)?|forger?y|tamper(?:ed|ing)?|compromis(?:ed|ing)?|unauthori[sz]ed|unauthenticated|hardcoded|plaintext|clear[- ]?text|unencrypted|weak|broken|missing\s+(?:auth(?:entication|orization)?|permission|check|validation|control|encryption|token|csrf|mfa)|insecure|misconfigur(?:ed|ation)|flaw|cve-\d{4}-\d+|attack(?:er|ed)?|malicious|phish(?:ing)?|ransom(?:ware)?|trojan|backdoor|webshell|exfiltrat(?:e|ed|ion)|stuffing|brute[- ]?force|dump(?:ed)?|stolen)\b/i;

// Signals that a security term appears in a non-incident context (documentation, tests,
// training, or explicitly dismissed false positives) rather than an active security defect.
const BENIGN_OR_NEGATED_PATTERN = /\b(false\s+positive|not\s+(?:a\s+)?security\s+(?:issue|bug|risk|vulnerability)|no\s+security\s+(?:impact|implications|issue|vulnerability)|not\s+(?:vulnerable|exploitable)|training\s+(?:slides|material|session)|security\s+(?:awareness\s+)?training|phishing\s+simulation|documentation\s+only|(?:update|add|write)\s+(?:security\s+)?documentation\s+(?:for|about|on)|(?:add|write)\s+unit\s+tests?\s+for|unit\s+test\s+fixture)\b/i;

/**
 * Declarative rule table for vulnerability/threat categories.
 * Each rule specifies:
 * - id: stable category identifier
 * - label: human-readable indicator label shown in UI / explanations
 * - severity: base urgency when matched
 * - strongPatterns: unambiguous vulnerability/incident patterns
 * - contextualTerms: terms that require `RISK_CONTEXT_PATTERN` to avoid false positives
 * - actions: practical investigation and remediation steps for this threat class
 */
const THREAT_RULES = [
    {
        id: 'ransomware',
        label: 'ransomware',
        severity: 'Critical',
        strongPatterns: [
            /\bransomware\b/i,
            /\bransom\s+(?:note|demand)\b/i,
            /\bcrypto[- ]?locker\b/i,
            /\bfiles?\s+encrypted\s+by\s+(?:attacker|malware)\b/i
        ],
        contextualTerms: [],
        actions: [
            'Isolate affected endpoints, servers, and network shares immediately to stop lateral movement.',
            'Preserve volatile forensic evidence and logs before wiping or rebuilding hosts.',
            'Verify integrity of offline or immutable backups and escalate to the incident response team.'
        ]
    },
    {
        id: 'rce',
        label: 'remote code execution',
        severity: 'Critical',
        strongPatterns: [
            /\bremote\s+code\s+execution\b/i,
            /\barbitrary\s+(?:code|command)\s+execution\b/i,
            /\brce\b/i,
            /\b(?:os\s+)?command\s+injection\b/i,
            /\b(?:unsafe\s+deserialization|deserialization\s+vulnerability)\b/i,
            /\b(?:server[- ]side\s+template\s+injection|ssti)\b/i,
            /\bweb\s*shell\b/i
        ],
        contextualTerms: [/\bcode\s+execution\b/i, /\bshell\s+upload\b/i, /\beval\s+injection\b/i],
        actions: [
            'Block external access or disable the vulnerable endpoint immediately as a temporary containment measure.',
            'Audit server process logs, spawned shells, and outbound network connections for signs of compromise.',
            'Remove dynamic command/code evaluation and enforce strict input allowlisting and safe APIs.'
        ]
    },
    {
        id: 'data_breach',
        label: 'data breach',
        severity: 'Critical',
        strongPatterns: [
            /\b(?:confirmed\s+)?data\s+breach\b/i,
            /\bdata\s+exfiltration\b/i,
            /\bdatabase\s+dump\b/i,
            /\bconfirmed\s+breach\b/i,
            /\b(?:pii|customer\s+(?:data|records?)|user\s+(?:data|records?))\s+(?:exposed|leaked|breach(?:ed)?|exfiltrated)\b/i,
            /\bpublic(?:ly)?\s+(?:accessible|exposed)\s+(?:s3\s+)?bucket\b/i
        ],
        contextualTerms: [],
        actions: [
            'Contain the data exposure path immediately and revoke affected access tokens or public links.',
            'Determine the exact scope of exposed records, user accounts, and regulated PII.',
            'Preserve access logs and notify security/legal stakeholders for breach assessment.'
        ]
    },
    {
        id: 'data_leak',
        label: 'data leak',
        severity: 'High',
        strongPatterns: [
            /\bdata\s+leak(?:age)?\b/i,
            /\bsensitive\s+data\s+(?:exposed|leaked|disclosure)\b/i
        ],
        contextualTerms: [],
        actions: [
            'Restrict the leaking endpoint, export, or storage location immediately.',
            'Determine what sensitive fields were exposed and review access logs for external retrieval.'
        ]
    },
    {
        id: 'sql_injection',
        label: 'sql injection',
        severity: 'High',
        strongPatterns: [
            /\bsql[- ]injection\b/i,
            /\bsqli\b/i,
            /\bunion\s+select\b/i,
            /\b(?:blind|boolean|time|error)[- ]based\s+sql(?:\s+injection)?\b/i
        ],
        contextualTerms: [],
        actions: [
            'Inspect all database queries in the affected component and replace string concatenation with parameterized queries or prepared statements.',
            'Review database and WAF logs for suspicious query payloads or unauthorized data reads.',
            'Restrict database account privileges to least privilege for the affected service.'
        ]
    },
    {
        id: 'xss',
        label: 'cross-site scripting (xss)',
        severity: 'High',
        strongPatterns: [
            /\bxss\b/i,
            /\bcross[- ]site\s+scripting\b/i,
            /\b(?:stored|reflected|dom[- ]based)\s+xss\b/i,
            /\b(?:script|html)\s+injection\b/i
        ],
        contextualTerms: [/\bdangerouslysetinnerhtml\b/i, /\binnerhtml\b/i],
        actions: [
            'Apply context-aware output encoding and sanitize user-supplied HTML/rich text before rendering.',
            'Verify Content-Security-Policy (CSP) headers and confirm session cookies use HttpOnly and Secure flags.',
            'Audit persisted records if stored XSS is suspected and purge malicious payloads.'
        ]
    },
    {
        id: 'ssrf',
        label: 'ssrf',
        severity: 'High',
        strongPatterns: [
            /\bssrf\b/i,
            /\bserver[- ]side\s+request\s+forgery\b/i,
            /\b169\.254\.169\.254\b/
        ],
        contextualTerms: [/\b(?:cloud|aws|instance)?\s*metadata\s+(?:endpoint|service)\b/i],
        actions: [
            'Enforce a strict URL/hostname allowlist for outbound server requests and block private, loopback, and link-local IP ranges (e.g. 169.254.169.254).',
            'Disable HTTP redirects on server-side fetchers or re-validate resolved IPs on each hop.',
            'Check outbound proxy/VPC logs for requests targeting internal services or cloud metadata.'
        ]
    },
    {
        id: 'privilege_escalation',
        label: 'privilege escalation',
        severity: 'High',
        strongPatterns: [
            /\bprivilege\s+escalation\b/i,
            /\bprivesc\b/i,
            /\b(?:vertical|horizontal)\s+(?:privilege\s+)?escalation\b/i,
            /\bescalat(?:e|ing)\s+(?:privileges|to\s+admin)\b/i,
            /\badmin\s+(?:takeover|bypass)\b/i
        ],
        contextualTerms: [/\belevated\s+privileges\b/i],
        actions: [
            'Audit role assignment logic, permission boundaries, and admin elevation paths immediately.',
            'Check audit logs for recent role changes or accounts granted unexpected administrative privileges.',
            'Enforce server-side role checks before executing privileged mutations.'
        ]
    },
    {
        id: 'credential_leak',
        label: 'credential leak / exposed secrets',
        severity: 'High',
        strongPatterns: [
            /\bcredential\s+leak(?:age|ed)?\b/i,
            /\btoken\s+leak(?:age|ed)?\b/i,
            /\bexposed\s+(?:api\s+keys?|secrets?|tokens?|credentials?|passwords?)\b/i,
            /\b(?:api\s+keys?|secrets?|secret\s+keys?|private\s+keys?|tokens?|credentials?|passwords?)\s+(?:exposed|leaked|committed|in\s+logs)\b/i,
            /\bleaked\s+(?:api\s+keys?|secrets?|tokens?|credentials?|passwords?)\b/i,
            /\bhardcoded\s+(?:passwords?|secrets?|api\s+keys?|tokens?|credentials?)\b/i,
            /\bplaintext\s+passwords?\b/i,
            /\baws\s+access\s+key\b/i,
            /\b(?:stolen|compromised)\s+credentials?\b/i
        ],
        contextualTerms: [/\bpasswords?\b/i, /\bcredentials?\b/i, /\bapi\s+keys?\b/i, /\bsecret\s+keys?\b/i, /\bbearer\s+tokens?\b/i],
        actions: [
            'Revoke and rotate the exposed credentials, API keys, or tokens immediately.',
            'Remove hardcoded secrets from source code/config, purge them from repository history if committed, and move them to a secrets manager.',
            'Audit access logs for any unauthorized usage of the exposed credentials before rotation.'
        ]
    },
    {
        id: 'authorization',
        label: 'authorization / access control issue',
        severity: 'High',
        strongPatterns: [
            /\bunauthorized\s+access\b/i,
            /\bbroken\s+(?:object\s+level\s+)?(?:access\s+control|authorization)\b/i,
            /\b(?:idor|bola)\b/i,
            /\binsecure\s+direct\s+object\s+reference\b/i,
            /\b(?:missing|bypass(?:ed|ing)?)\s+(?:authorization|permission\s+checks?)\b/i,
            /\bcross[- ]tenant\s+(?:data\s+)?access\b/i,
            /\baccess\s+control\s+(?:bypass|flaw|vulnerability)\b/i
        ],
        contextualTerms: [/\bauthorization\b/i, /\baccess\s+control\b/i, /\bunauthorized\b/i],
        actions: [
            'Enforce server-side object-level and tenant-level authorization checks on every affected API endpoint.',
            'Audit access logs to identify whether unauthorized users read or modified protected resources.',
            'Add automated authorization regression tests covering unprivileged and cross-tenant roles.'
        ]
    },
    {
        id: 'authentication',
        label: 'authentication vulnerability',
        severity: 'High',
        strongPatterns: [
            /\bauth(?:entication)?\s+bypass\b/i,
            /\bbroken\s+authentication\b/i,
            /\bunauthenticated\s+access\b/i,
            /\bsession\s+(?:fixation|hijacking)\b/i,
            /\bmfa\s+bypass\b/i,
            /\bmissing\s+mfa\b/i,
            /\bjwt\s+(?:forgery|bypass|none\s+algorithm)\b/i,
            /\b(?:expired|invalid)\s+(?:jwt|token)s?\s+(?:still\s+)?accepted\b/i,
            /\bcredential\s+stuffing\b/i
        ],
        contextualTerms: [/\bauthentication\b/i, /\bbrute[- ]?force\b/i, /\bsession\s+tokens?\b/i],
        actions: [
            'Audit the authentication flow, token signature verification, and session lifecycle handling.',
            'Invalidate active sessions if token forgery or session hijacking is possible, and enforce rate limiting / MFA.',
            'Inspect authentication logs for anomalous login spikes or bypassed checks.'
        ]
    },
    {
        id: 'malware',
        label: 'malware',
        severity: 'High',
        strongPatterns: [
            /\bmalware\b/i,
            /\btrojan\b/i,
            /\bbackdoor\b/i,
            /\bspyware\b/i,
            /\bkeylogger\b/i,
            /\bcryptominer\b/i,
            /\bmalicious\s+(?:payload|package|script|binary)\b/i
        ],
        contextualTerms: [],
        actions: [
            'Quarantine the affected host, container, or package artifact immediately.',
            'Extract file hashes/indicators of compromise (IOCs) and scan peer systems for persistence mechanisms.',
            'Rebuild compromised workloads from trusted clean images after root cause remediation.'
        ]
    },
    {
        id: 'csrf',
        label: 'csrf',
        severity: 'Medium',
        strongPatterns: [
            /\bcsrf\b/i,
            /\bxsrf\b/i,
            /\bcross[- ]site\s+request\s+forgery\b/i
        ],
        contextualTerms: [],
        actions: [
            'Require validated anti-CSRF tokens on all state-changing requests and enforce SameSite=Lax/Strict cookies.',
            'Verify Origin and Referer header checks on sensitive endpoints.'
        ]
    },
    {
        id: 'phishing',
        label: 'phishing',
        severity: 'Medium',
        strongPatterns: [
            /\b(?:spear\s+)?phishing\b/i,
            /\bcredential\s+harvesting\b/i,
            /\bspoofed\s+login\b/i
        ],
        contextualTerms: [],
        actions: [
            'Block the reported phishing URLs/sender domains and remove malicious messages from user inboxes.',
            'Check mail and SSO logs to identify any users who clicked links or submitted credentials, and reset their sessions/passwords.'
        ]
    },
    {
        id: 'encryption_weakness',
        label: 'encryption weakness',
        severity: 'Medium',
        strongPatterns: [
            /\b(?:weak|broken|missing|no)\s+encryption\b/i,
            /\bunencrypted\s+(?:data|traffic|storage|pii|passwords?)\b/i
        ],
        contextualTerms: [/\bencryption\b/i],
        actions: [
            'Enforce modern authenticated encryption (TLS 1.2+ in transit, AES-256-GCM at rest) for affected data paths.',
            'Rotate any keys or secrets previously protected with deprecated ciphers or plaintext storage.'
        ]
    },
    {
        id: 'general_security',
        label: 'security vulnerability',
        severity: 'Medium',
        strongPatterns: [
            /\bcve-\d{4}-\d+\b/i,
            /\bsecurity\s+(?:vulnerability|flaw|incident|advisory|breach|bug|risk|defect|exposure)\b/i,
            /\bcritical\s+vulnerability\b/i
        ],
        contextualTerms: [/\bvulnerab(?:le|ility|ilities)\b/i],
        actions: [
            'Review the affected component, dependency versions, and advisory details to confirm exploitability.',
            'Check relevant application and access logs for signs of abuse.',
            'Apply the vendor patch or mitigating controls and verify with targeted regression tests.'
        ]
    }
];

/**
 * Recursively extracts plain text from Jira fields such as `description`.
 * Supports plain strings, Atlassian Document Format (ADF) trees, arrays,
 * and arbitrary objects while ignoring ADF structural metadata keys, bounding depth,
 * and guarding object cycles.
 */
export function extractText(value, visited = new WeakSet(), depth = 0) {
    if (value === null || value === undefined || depth > MAX_EXTRACT_DEPTH) {
        return '';
    }

    if (typeof value === 'string') {
        return value;
    }

    if (typeof value !== 'object') {
        return '';
    }

    if (visited.has(value)) {
        return '';
    }
    visited.add(value);

    if (Array.isArray(value)) {
        return value
            .map(item => extractText(item, visited, depth + 1))
            .filter(Boolean)
            .join(' ');
    }

    // Handle Atlassian Document Format (ADF) nodes specifically so structural properties
    // like `type: "paragraph"` or `localId` UUIDs do not pollute text analysis.
    if (typeof value.type === 'string' && ('content' in value || 'text' in value || 'attrs' in value)) {
        const parts = [];
        if (typeof value.text === 'string') {
            parts.push(value.text);
        }
        if (value.attrs && typeof value.attrs === 'object') {
            for (const attrKey of ['text', 'title', 'url', 'alt']) {
                if (typeof value.attrs[attrKey] === 'string') {
                    parts.push(value.attrs[attrKey]);
                }
            }
        }
        if (value.content !== undefined) {
            const nested = extractText(value.content, visited, depth + 1);
            if (nested) {
                parts.push(nested);
            }
        }
        return parts.join(' ').replace(/\s+/g, ' ').trim();
    }

    // Generic fallback for non-ADF objects (e.g. `{ body: '...' }` or custom wrappers).
    const parts = [];
    for (const [key, entry] of Object.entries(value)) {
        if (ADF_IGNORED_KEYS.has(key)) {
            continue;
        }
        const extracted = extractText(entry, visited, depth + 1);
        if (extracted) {
            parts.push(extracted);
        }
    }
    return parts.join(' ').replace(/\s+/g, ' ').trim();
}

/**
 * Picks the higher of two severity levels (`Low` < `Medium` < `High` < `Critical`).
 */
function maxSeverity(current, candidate) {
    return SEVERITY_RANK[candidate] > SEVERITY_RANK[current] ? candidate : current;
}

/**
 * Collects up to `limit` unique recommended actions across all matched rule categories
 * using round-robin selection so multi-vulnerability issues retain guidance for each threat.
 */
function collectBalancedActions(matchedRules, urgency, limit = 6) {
    const selected = [];
    const seen = new Set();

    const addAction = (action) => {
        if (action && !seen.has(action) && selected.length < limit) {
            seen.add(action);
            selected.push(action);
        }
    };

    if (urgency === 'Critical') {
        addAction('Escalate immediately to the security/incident response lead and begin containment.');
    }

    const maxSteps = Math.max(...matchedRules.map(rule => rule.actions.length), 0);
    for (let stepIndex = 0; stepIndex < maxSteps && selected.length < limit; stepIndex++) {
        for (const rule of matchedRules) {
            if (stepIndex < rule.actions.length) {
                addAction(rule.actions[stepIndex]);
            }
            if (selected.length >= limit) {
                break;
            }
        }
    }

    return selected;
}

/**
 * Runs rule-based, zero-cost security triage against a Jira issue payload.
 * Combines strong threat signatures with contextual risk checks and benign/negated
 * filtering so ordinary Jira tasks do not generate high-severity false alarms.
 */
export function analyseSecurity(issue) {
    const summaryText = typeof issue?.fields?.summary === 'string' ? issue.fields.summary : '';
    const descriptionText = extractText(issue?.fields?.description);
    const text = `${summaryText} ${descriptionText}`.replace(/\s+/g, ' ').trim();

    if (!text) {
        return {
            isSecurityRelated: false,
            urgency: 'Low',
            matchedKeywords: [],
            explanation: 'Issue summary and description are empty; no security indicators were found.',
            recommendedActions: [
                'Add a clear issue summary and description if security triage is required.',
                'Review the issue manually before closing or deprioritising.'
            ]
        };
    }

    const hasRiskContext = RISK_CONTEXT_PATTERN.test(text);
    const hasActiveExploit = ACTIVE_EXPLOIT_PATTERN.test(text);
    const isBenignOrNegated = BENIGN_OR_NEGATED_PATTERN.test(text) && !hasActiveExploit;

    const matchedRules = [];
    const matchedLabels = [];
    let urgency = 'Low';

    for (const rule of THREAT_RULES) {
        const matchedStrong = rule.strongPatterns.some(pattern => pattern.test(text));
        const matchedContextual =
            !matchedStrong &&
            hasRiskContext &&
            rule.contextualTerms.some(pattern => pattern.test(text));

        if (!matchedStrong && !matchedContextual) {
            continue;
        }

        matchedRules.push(rule);
        matchedLabels.push(rule.label);
        urgency = maxSeverity(urgency, rule.severity);
    }

    // Active exploitation or explicit critical severity alongside concrete security indicators
    // escalates urgency to Critical (unless the ticket explicitly states a false positive/benign test).
    if (matchedLabels.length > 0 && !isBenignOrNegated) {
        if (
            hasActiveExploit ||
            /\bcritical\s+vulnerability\b/i.test(text) ||
            /\bseverity:\s*critical\b/i.test(text) ||
            /\bcvss(?:\s+score)?[:\s]+(?:9\.\d|10(?:\.0)?)\b/i.test(text)
        ) {
            urgency = 'Critical';
        }
    }

    // If the issue explicitly states it is a false positive, training material, or unit-test fixture
    // without active exploitation, downgrade severity to avoid false high-urgency alerts.
    if (matchedLabels.length > 0 && isBenignOrNegated) {
        return {
            isSecurityRelated: false,
            urgency: 'Low',
            matchedKeywords: matchedLabels,
            explanation: `Security terms (${matchedLabels.join(', ')}) appear in a benign, test, or negated context; classified as Low urgency.`,
            recommendedActions: [
                'Confirm the issue genuinely refers to documentation, tests, or a verified false positive.',
                'Escalate manually only if live production exposure is discovered.'
            ]
        };
    }

    const isSecurityRelated = matchedLabels.length > 0;

    if (!isSecurityRelated) {
        return {
            isSecurityRelated: false,
            urgency: 'Low',
            matchedKeywords: [],
            explanation: 'No recognised security vulnerability or incident indicators were found.',
            recommendedActions: [
                'Proceed with normal engineering triage.',
                'Re-run triage if new vulnerability or exposure details are added to the issue.'
            ]
        };
    }

    return {
        isSecurityRelated: true,
        urgency,
        matchedKeywords: matchedLabels,
        explanation: hasActiveExploit
            ? `Critical urgency due to active exploitation / live incident indicators alongside: ${matchedLabels.join(', ')}.`
            : `Security indicators detected (${matchedLabels.join(', ')}), classified as ${urgency} urgency.`,
        recommendedActions: collectBalancedActions(matchedRules, urgency, 6)
    };
}
