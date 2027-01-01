"""Check the catalog and quick start command offline."""
import re
import subprocess
import unittest

import verify as ci
from compat import APPLICATIONS, BETA_APPS


class PublicGuide(unittest.TestCase):
    def test_readme_catalog(self):
        readme = (ci.ROOT / 'README.md').read_text(encoding='utf-8')
        intro = readme.split('## Catalog', 1)[1].partition('\n## ')[0]
        betas = tuple(app for key,app in BETA_APPS.items() if key != 'store')
        count = re.search(r'\b(\d+) stable apps? and (\d+) betas?\b', intro)
        self.assertIsNotNone(count, 'Include the stable and beta app counts in the README')
        self.assertEqual(tuple(map(int,count.groups())), (len(APPLICATIONS),len(betas)))
        rows = [line.split('|') for line in intro.splitlines() if line.startswith('|')][2:]
        catalog = APPLICATIONS + betas
        self.assertEqual(len(rows), len(catalog), 'Update the app table')
        for row, app in zip(rows, catalog):
            self.assertIn(app.name, row[1])
            self.assertEqual(row[2].strip(), app.category)
            self.assertEqual('**Beta**' in row[1], app in betas)

    def test_readme_stays_single_app(self):
        text = (ci.ROOT / 'README.md').read_text(encoding='utf-8')
        self.assertIn('one app at a time',text.lower())
        self.assertIn('/data/ucg-fiber/current/open',text)
        self.assertLess(text.index('## Quick start'),text.index('## Catalog'))
        self.assertNotIn('1,2',text)

    def test_setup_describes_device_guard_defaults(self):
        for guide in ('README.md','docs/installation.md'):
            text=(ci.ROOT/guide).read_text(encoding='utf-8')
            self.assertIn('except those marked **Device Guard**',text)
            self.assertNotIn('all eligible networks',text.lower())

    def test_shortcut_and_fallback(self):
        for guide in ('README.md','docs/maintenance.md','docs/recovery.md'):
            with self.subTest(guide=guide):
                text=(ci.ROOT/guide).read_text(encoding='utf-8')
                self.assertLess(text.index('unifistore'),text.index('/data/ucg-fiber/current/open'))

    def test_setup_guide_is_reachable(self):
        home = (ci.ROOT / 'README.md').read_text(encoding='utf-8')
        self.assertIn(f'({ci.notes.REPO}/blob/main/docs/README.md)', home)
        guide = (ci.ROOT / 'docs/README.md').read_text(encoding='utf-8')
        for page in ('installation.md', 'maintenance.md', 'recovery.md'):
            with self.subTest(page=page):
                self.assertIn(f'({page})', guide)

    def test_gateway_feedback_belongs_in_testing_guide(self):
        template = 'gateway-test.yml'
        self.assertTrue((ci.ROOT / '.github' / 'ISSUE_TEMPLATE' / template).is_file())
        link = f'({ci.notes.REPO}/issues/new?template={template})'
        self.assertIn(link, (ci.ROOT / 'TESTING.md').read_text(encoding='utf-8'))
        for guide in ('README.md', 'docs/README.md'):
            with self.subTest(guide=guide):
                self.assertNotIn(template, (ci.ROOT / guide).read_text(encoding='utf-8'))

    def test_first_command(self):
        version = ci.pack.version(ci.pack.collect(ci.ROOT)[1])
        url = f'https://raw.githubusercontent.com/Jassett/edgeos-app-store/v{version}/install.sh'
        expected = ("( installer=$(curl -q -fsSL --proto '=https' --proto-redir '=https' "
                    f'--max-time 60 {url}) && bash -c "$installer" )')
        for guide in ('README.md', 'docs/installation.md'):
            text = (ci.ROOT / guide).read_text(encoding='utf-8')
            first = re.search(r'^```[^\n]*\n(.*?)\n```$', text, re.M | re.S)
            self.assertIsNotNone(first, guide)
            self.assertEqual(first[1], expected, guide)

        # A partial response can contain valid shell code. Only run it on success.
        stub = """curl() { echo 'echo wizard'; return "$result"; }
"""
        for shell in ('sh', 'bash'):
            for code in (0, 18, 22):
                with self.subTest(shell=shell, curl=code):
                    proc = subprocess.run([shell, '-c', f'result={code}\n' + stub + expected],
                                          text=True, capture_output=True, timeout=5)
                    self.assertEqual(proc.returncode, code, proc.stderr)
                    self.assertEqual(proc.stdout, '' if code else 'wizard\n')
