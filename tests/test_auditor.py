import json
import tempfile
import unittest
from pathlib import Path
from auditor import audit, markdown, main


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name).resolve()

    def tearDown(self):
        self.temp.cleanup()

    def put(self, path, content):
        p = self.root / path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding='utf-8')

    def rule(self, report, rule):
        return next(f for f in report['findings'] if f['rule'] == rule)

    def test_redacts_secret_like_value(self):
        token = 'sk_live_' + 'x' * 24
        self.put('src/index.js', f'const value = "{token}";')
        report = audit(self.root)
        self.assertEqual(self.rule(report, 'SEC-001')['status'], 'WARN')
        self.assertIn('src/index.js:1', json.dumps(report))
        self.assertNotIn(token, json.dumps(report))
        self.assertNotIn(token, markdown(report))

    def test_excludes_generated_and_dependency_dirs(self):
        self.put('node_modules/example/a.js', 'ghp_' + 'a' * 40)
        self.put('dist/a.js', 'ghp_' + 'a' * 40)
        self.assertEqual(audit(self.root)['coverage']['text_files_inspected'], 0)

    def test_incomplete_project(self):
        self.put('package.json', '{"scripts": {"build": "vite build"}}')
        report = audit(self.root)
        self.assertEqual(self.rule(report, 'SUP-001')['status'], 'WARN')
        self.assertEqual(self.rule(report, 'BUILD-001')['status'], 'PASS')
        self.assertEqual(report['decision'], 'REVIEW_REQUIRED')

    def test_malformed_package(self):
        self.put('package.json', '{broken')
        self.assertEqual(self.rule(audit(self.root), 'BUILD-001')['status'], 'WARN')

    def test_still_requires_manual_review(self):
        for path, content in {'package.json':'{"scripts":{"test":"test-runner","build":"builder"}}',
            'package-lock.json':'{}', 'README.md':'Hello', '.github/workflows/ci.yml':'name: CI'}.items():
            self.put(path, content)
        report = audit(self.root)
        self.assertEqual(report['decision'], 'REVIEW_REQUIRED')
        self.assertEqual(self.rule(report, 'SEC-003')['status'], 'UNKNOWN')

    def test_report_does_not_overwrite(self):
        self.put('existing.json', 'keep')
        path = self.root / 'existing.json'
        self.assertEqual(main([str(self.root), '--format', 'json', '--output', str(path)]), 1)
        self.assertEqual(path.read_text(), 'keep')

    def test_oversized_file_is_not_passed_as_complete_scan(self):
        self.put('big.js', 'a' * (1024 * 1024 + 1))
        report = audit(self.root)
        self.assertEqual(report['coverage']['oversized_text_files'], 1)
        self.assertEqual(self.rule(report, 'SEC-001')['status'], 'UNKNOWN')


if __name__ == '__main__':
    unittest.main()
