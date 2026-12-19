#!/usr/bin/env python3
"""Local, read-only product-readiness audit (experimental MVP)."""
import argparse
import json
import os
import re
import sys
from pathlib import Path

VERSION = '0.1.0'
SKIP_DIRS = {'.git', 'node_modules', '.venv', 'venv', 'dist', 'build', '.next', 'coverage', '__pycache__', '.cache'}
TEXT_EXTENSIONS = {'.js', '.jsx', '.ts', '.tsx', '.json', '.py', '.yaml', '.yml', '.toml', '.ini', '.cfg', '.env', '.html', '.sql', '.sh', '.ps1', '.md', '.txt', '.mjs', '.cjs'}
SECRET_PATTERNS = {
    'AWS access-key-shaped value': re.compile(r'\b(?:AKIA|ASIA)[A-Z0-9]{16}\b'),
    'GitHub token-shaped value': re.compile(r'\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b'),
    'Stripe secret-key-shaped value': re.compile(r'\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b'),
    'OpenAI key-shaped value': re.compile(r'\bsk-(?:proj-)?[A-Za-z0-9_-]{30,}\b'),
    'Private key marker': re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----'),
}
MAX_FILES = 10000
MAX_BYTES = 1024 * 1024


def finding(rule, category, status, severity, title, evidence, action):
    return {'rule': rule, 'category': category, 'status': status, 'severity': severity,
            'title': title, 'evidence': evidence, 'action': action}


def inventory(root):
    files = []
    inaccessible = 0
    capped = False
    def on_error(_):
        nonlocal inaccessible
        inaccessible += 1
    for directory, dirs, names in os.walk(root, followlinks=False, onerror=on_error):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not (Path(directory) / d).is_symlink())
        for name in sorted(names):
            p = Path(directory) / name
            if p.is_symlink() or not p.is_file():
                continue
            try:
                if not p.resolve().is_relative_to(root):
                    continue
            except OSError:
                inaccessible += 1
                continue
            if len(files) >= MAX_FILES:
                capped = True
                return files, inaccessible, capped
            files.append(p)
    return files, inaccessible, capped


def audit(path):
    root = Path(path).resolve(strict=True)
    if not root.is_dir():
        raise ValueError('Project path must be a directory')
    files, inaccessible, capped = inventory(root)
    names = {p.relative_to(root).as_posix() for p in files}
    findings = []
    hits = []
    unreadable = 0
    scanned = 0
    oversized = 0
    for p in files:
        if p.suffix.lower() not in TEXT_EXTENSIONS and not p.name.startswith('.env'):
            continue
        try:
            if p.stat().st_size > MAX_BYTES:
                oversized += 1
                continue
            content = p.read_text(encoding='utf-8')
        except (OSError, UnicodeError):
            unreadable += 1
            continue
        scanned += 1
        for number, line in enumerate(content.splitlines(), 1):
            for kind, regex in SECRET_PATTERNS.items():
                if regex.search(line):
                    hits.append(f'{p.relative_to(root).as_posix()}:{number} ({kind}; value redacted)')
    partial = bool(inaccessible or capped or unreadable or oversized)
    findings.append(finding('SEC-001', 'Security', 'WARN' if hits else ('UNKNOWN' if partial else 'PASS'),
        'HIGH' if hits else 'INFO', 'Potential exposed credential patterns', hits or ['No supported patterns detected in inspected text files.'],
        'Verify each potential match. Revoke and rotate any real secret; store it outside the source tree. Detection is heuristic.'))
    env_files = sorted(n for n in names if Path(n).name.startswith('.env') and Path(n).name not in {'.env.example', '.env.sample', '.env.template'})
    findings.append(finding('SEC-002', 'Security', 'WARN' if env_files else 'PASS', 'HIGH' if env_files else 'INFO',
        'Environment files in project tree', env_files or ['No non-template .env files found.'],
        'Check whether each file is tracked, excluded from builds, and protected from public access. File presence alone is not a leak.'))
    has_package = 'package.json' in names
    has_python = bool({'pyproject.toml', 'requirements.txt'} & names)
    scripts = {}
    package_invalid = False
    if has_package:
        try:
            value = json.loads((root / 'package.json').read_text(encoding='utf-8'))
            scripts = value.get('scripts', {}) if isinstance(value, dict) else {}
            if not isinstance(value, dict) or not isinstance(scripts, dict):
                package_invalid = True
                scripts = {}
        except (OSError, UnicodeError, ValueError):
            package_invalid = True
    locks = sorted({'package-lock.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lock', 'bun.lockb'} & names)
    findings.append(finding('SUP-001', 'Supply chain', ('UNKNOWN' if partial else 'NA') if not has_package else ('PASS' if locks else 'WARN'), 'MEDIUM',
        'JavaScript dependency lockfile', locks or ['No supported root lockfile found.'],
        'Commit a lockfile from your package manager and use reproducible installs. A lockfile does not prove dependencies are safe.'))
    test_files = sorted(n for n in names if re.search(r'(^|/)(tests?|__tests__)/|\.(test|spec)\.', n))
    test_evidence = (['package.json declares a test script.'] if scripts.get('test') else []) + test_files[:30]
    findings.append(finding('QA-001', 'Testing', 'PASS' if test_evidence else 'WARN', 'MEDIUM', 'Test setup evidence',
        test_evidence or ['No conventional test files or JavaScript test script found.'],
        'Run automated tests for critical user journeys and failure cases. Presence of a test file does not prove the tests pass.'))
    readme = sorted(n for n in names if '/' not in n and Path(n).name.lower().startswith('readme'))
    findings.append(finding('DOC-001', 'Documentation', 'PASS' if readme else 'WARN', 'LOW', 'Project README',
        readme or ['No root README found.'], 'Document setup, architecture, deployment, environment variable names and recovery steps. Never include secrets.'))
    workflows = sorted(n for n in names if n.startswith('.github/workflows/') and Path(n).suffix in {'.yml', '.yaml'})
    findings.append(finding('OPS-001', 'Operations', 'PASS' if workflows else 'UNKNOWN', 'MEDIUM', 'CI evidence',
        workflows or ['No GitHub Actions workflow found; other CI systems are not inspected.'],
        'Verify CI runs builds, tests and security checks before deployment.'))
    findings.append(finding('BUILD-001', 'Build', ('UNKNOWN' if partial else 'NA') if not has_package else ('PASS' if scripts.get('build') and not package_invalid else 'WARN'), 'MEDIUM',
        'JavaScript build command', ['A build script is declared.'] if scripts.get('build') else ['No readable build script found.'],
        'Run a production build in a trusted isolated environment; this auditor never executes repository scripts.'))
    for rule, category, title, action in [
        ('SEC-003', 'Security', 'Authentication and authorization', 'Verify server-side permissions with isolated test accounts, including object ownership and admin boundaries.'),
        ('SEC-004', 'Security', 'Dependency vulnerabilities', 'Run a current dependency security scanner and review the findings.'),
        ('PRIV-001', 'Privacy', 'Data handling and legal obligations', 'Map collected data, retention, disclosures and jurisdiction-specific requirements with qualified review.'),
        ('OPS-002', 'Operations', 'Backup and recovery', 'Prove backup restoration and document monitoring, incident response and rollback.'),
        ('QA-002', 'Testing', 'Runtime, business logic and performance', 'Test in an authorized staging environment with representative user journeys, load and failure cases.'),
        ('UX-001', 'Accessibility', 'Accessibility and usability', 'Run accessibility checks and review key workflows with users.')]:
        findings.append(finding(rule, category, 'UNKNOWN', 'REVIEW', title, ['Not tested by this version.'], action))
    coverage = {'files_seen': len(files), 'text_files_inspected': scanned, 'unreadable_text_files': unreadable,
                'oversized_text_files': oversized, 'directory_errors': inaccessible, 'file_cap_reached': capped,
                'excluded_directories': sorted(SKIP_DIRS), 'max_text_file_bytes': MAX_BYTES}
    summary = {status: sum(f['status'] == status for f in findings) for status in ['PASS', 'WARN', 'UNKNOWN', 'NA']}
    return {'schema_version': '1', 'auditor_version': VERSION, 'project': root.name,
            'detected_stack': {'javascript': has_package, 'python': has_python}, 'coverage': coverage,
            'decision': 'REVIEW_REQUIRED', 'summary': summary, 'findings': findings,
            'limitations': 'Experimental static, read-only checks. No exploit, live-site, runtime, legal compliance or full readiness verification. PASS means only the stated evidence was found. No safety guarantee.'}


def markdown(result):
    lines = ['# Product readiness audit', '', f"Project: {result['project']}", f"Decision: **{result['decision']}**", '',
             result['limitations'], '', '## Summary', '', ', '.join(f'{k}: {v}' for k, v in result['summary'].items()), '', '## Coverage', '']
    for k, v in result['coverage'].items():
        lines.append(f'- {k}: {v}')
    lines += ['', '## Findings', '']
    for f in sorted(result['findings'], key=lambda x: ({'WARN': 0, 'UNKNOWN': 1, 'PASS': 2, 'NA': 3}[x['status']], x['rule'])):
        lines += [f"### {f['rule']} — {f['title']}", f"**{f['status']} / {f['severity']}**", '', *[f'- {e}' for e in f['evidence']], '', f"Action: {f['action']}", '']
    return '\n'.join(lines) + '\n'


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('project', help='Local project directory you are authorized to read')
    parser.add_argument('--format', choices=['json', 'markdown'], default='markdown')
    parser.add_argument('--output', type=Path, help='Optional new report file (will not overwrite)')
    args = parser.parse_args(argv)
    try:
        result = audit(args.project)
        rendered = json.dumps(result, indent=2, ensure_ascii=False) + '\n' if args.format == 'json' else markdown(result)
        if args.output:
            with args.output.open('x', encoding='utf-8') as out:
                out.write(rendered)
        else:
            print(rendered, end='')
    except (OSError, ValueError) as exc:
        print(f'Audit failed: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
