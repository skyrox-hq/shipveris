# SHIPVERIS

**Open-source digital product readiness auditor.**

A local-first CLI for builders of AI-generated web apps. **Experimental v0.1.0**. Maintained under SKYROX.

## Quick start

Requires Python 3.10+; uses only the standard library. No API key or network access is required.

```powershell
python auditor.py 'C:\path\to\your\project'
python auditor.py 'C:\path\to\your\project' --format json --output readiness.json
python -m unittest discover -s tests -v
```

The report destination must not already exist. Only audit projects you own or are authorized to inspect. It does not execute project code, modify the target, or initiate network traffic. Paths in reports may be sensitive; review before sharing.

## What happens

1. A bounded local inventory skips common dependency/build directories, symbolic links and oversized text files.
2. The scanner looks for patterns that may indicate leaked credentials without recording their values.
3. It checks for environment files, a JavaScript lockfile/build script, tests, README and GitHub Actions workflows.
4. The report separates evidence from gaps that need more testing, with suggested next actions.

A PASS refers only to the narrow rule. WARN is potential concern, not a confirmed vulnerability. UNKNOWN means unverified. NA means not applicable within the rule scope. The final decision is intentionally `REVIEW_REQUIRED`: an automated static inspection cannot certify production readiness. Exit code 0 means the audit completed, not that the product is ready to ship.

## Scope and gaps

- No vulnerability database, taint analysis, dynamic test, dependency/license verification, authenticated API test, or privacy/legal certification.
- Secret detection is heuristic, with possible false positives and false negatives; binary/generated files and many credential types are not checked.
- Presence checks do not establish that scripts work, tests pass, CI is enabled or data is protected.
- The report is read-only but it may include paths; don't publish private reports without review.
- For production readiness, use authorized isolated environments and professional review for high-risk issues.

## Roadmap

- **v0.2**: adapters for dependency and secret scanners (e.g. Gitleaks, Trivy), versioned evidence schema, React/Supabase-specific config checks.
- **v0.3**: explicit product profile and applicability engine, evidence-backed checks mapped to OWASP ASVS; per-rule suppression with rationale.
- **v0.4**: authorized staging-only browser tests, tenant isolation and business logic checks, backup/restore drills.
- **Later**: optional AI explanation and remediation suggestions; no automatic deployment, no execution of untrusted project scripts by default.

## Contributing

Use issues and PRs. Add a fixture and a test for each new rule. Do not commit live credentials, customer data, or real private code. Report vulnerabilities in the auditor privately before public disclosure.

## License

MIT (see LICENSE). SHIPVERIS is the development name; trademark clearance is not yet complete.

