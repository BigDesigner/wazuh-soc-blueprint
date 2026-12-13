from collections import Counter
from base64 import b64decode
from itertools import combinations
import json
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory
import unittest
import xml.etree.ElementTree as ET


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
from build_dashboards import LOGO_KEY, LOGO_PATH, REFERENCE, dash_key, make_export, read_site, render_docs
from catalog import build_catalog
from check_sources import indexer_query


class BlueprintTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.site = read_site(ROOT / 'config/site.example.json')
        cls.catalog = build_catalog(cls.site)
        cls.records = make_export(cls.catalog, cls.site)
        cls.objects = {(item['type'], item['id']): item for item in cls.records}
        cls.panels = {page['number']: {panel['key']: panel for panel in page['panels']} for page in cls.catalog}

    def test_export_and_markdown_are_generated_from_catalog(self):
        path = ROOT / 'dashboards/exports/wazuh-soc.ndjson'
        self.assertEqual([json.loads(line) for line in path.read_text(encoding='utf-8').splitlines()], self.records)
        for page in self.catalog:
            with self.subTest(page=page['slug']):
                self.assertEqual((ROOT / 'dashboards' / page['legacy']).read_text(encoding='utf-8'), render_docs(page))

    def test_references_resolve_and_each_data_panel_is_used_once(self):
        self.assertEqual(len(self.records), len(self.objects))
        usage = Counter()
        for item in self.records:
            names = {ref['name'] for ref in item['references']}
            self.assertEqual(len(names), len(item['references']))
            for ref in item['references']:
                self.assertIn((ref['type'], ref['id']), self.objects)
                usage[ref['type'], ref['id']] += 1
            attrs = item['attributes']
            if 'kibanaSavedObjectMeta' in attrs:
                search = json.loads(attrs['kibanaSavedObjectMeta']['searchSourceJSON'])
                self.assertEqual(search['query']['language'], 'kuery')
                if 'indexRefName' in search:
                    self.assertEqual(search['indexRefName'], REFERENCE)
                    self.assertIn(REFERENCE, names)
            if item['type'] == 'dashboard':
                panels = json.loads(attrs['panelsJSON'])
                self.assertEqual({panel['panelRefName'] for panel in panels}, names)
        for kind, key in self.objects:
            if kind in {'search', 'visualization'}:
                expected = len(self.catalog) if key == f'wazuh-soc-{LOGO_KEY}' else 1
                self.assertEqual(usage[kind, key], expected)

    def test_dashboard_explanations_do_not_direct_users_to_other_views(self):
        navigation = re.compile(r'\[[^\]]+\]\(|#/view/|\bSOC\s+\d{2}\b|Telemetri ekran|yerleşik ekran|aşağıdaki ham olay panel', re.IGNORECASE)
        for record in self.records:
            attrs = record['attributes']
            with self.subTest(object_id=record['id']):
                self.assertNotRegex(attrs.get('description', ''), navigation)
        for page in self.catalog:
            key = 'wazuh-soc-' + dash_key(page)
            nav = self.objects['visualization', key + '-navigation']
            markdown = json.loads(nav['attributes']['visState'])['params']['markdown']
            self.assertIn(page['intro'], markdown)
            self.assertNotRegex(markdown, navigation)

    def test_dashboard_grids_are_complete(self):
        self.assertEqual([page['number'] for page in self.catalog], list(range(9)))
        for page in self.catalog:
            key = 'wazuh-soc-' + dash_key(page)
            dashboard = self.objects['dashboard', key]
            attrs = dashboard['attributes']
            self.assertEqual(attrs['timeFrom'], 'now-24h')
            panels = json.loads(attrs['panelsJSON'])
            cells = [entry['gridData'] for entry in panels]
            self.assertEqual(len(cells), 2 + len(page['panels']))
            self.assertEqual(len({cell['i'] for cell in cells}), len(cells))
            refs = {ref['name']: ref['id'] for ref in dashboard['references']}
            header = sorted((entry for entry in panels if entry['gridData']['y'] == 0),
                            key=lambda entry: entry['gridData']['x'])
            self.assertEqual([refs[entry['panelRefName']] for entry in header],
                             [f'wazuh-soc-{LOGO_KEY}', key + '-navigation'])
            self.assertEqual([(entry['gridData']['x'], entry['gridData']['w']) for entry in header],
                             [(0, 9), (9, 39)])
            self.assertEqual(header[0]['gridData']['h'], header[1]['gridData']['h'])
            self.assertTrue(all(entry['embeddableConfig']['hidePanelTitles'] for entry in header))
            for cell in cells:
                self.assertLessEqual(cell['x'] + cell['w'], 48)
                self.assertGreater(cell['h'], 0)
            for a, b in combinations(cells, 2):
                self.assertTrue(a['x'] + a['w'] <= b['x'] or b['x'] + b['w'] <= a['x']
                                or a['y'] + a['h'] <= b['y'] or b['y'] + b['h'] <= a['y'])

    def test_shared_logo_contains_the_local_png(self):
        logo = self.objects['visualization', f'wazuh-soc-{LOGO_KEY}']
        params = json.loads(logo['attributes']['visState'])['params']
        image = re.search(r'data:image/png;base64,([A-Za-z0-9+/]+={0,2})', params['markdown'])
        self.assertIsNotNone(image)
        self.assertEqual(b64decode(image[1], validate=True), LOGO_PATH.read_bytes())
        self.assertEqual(params['fontSize'], 8)
        self.assertEqual(logo['references'], [])

    def test_catalog_has_no_repeated_views(self):
        seen = set()
        for page in self.catalog:
            for row in page['panels']:
                signature = tuple(row[key] for key in ('source', 'kind', 'query', 'fields', 'interval', 'distinct'))
                self.assertTrue(signature not in seen, row['title'])
                self.assertEqual(row['query'].count('('), row['query'].count(')'), row['title'])
                seen.add(signature)

    def test_documentation_links_point_to_existing_files(self):
        for directory in (ROOT, ROOT / '.specs', ROOT / 'dashboards', ROOT / 'rules', ROOT / 'runbooks',
                          ROOT / 'ilm', ROOT / 'slack-alerts', ROOT / 'mitre', ROOT / '.memory-bank/audits'):
            for path in directory.glob('*.md'):
                for link in re.findall(r'\]\(([^)]+)\)', path.read_text(encoding='utf-8')):
                    if '://' in link or link.startswith('#'):
                        continue
                    target, _, anchor = link.partition('#')
                    destination = path.parent / target
                    self.assertTrue(destination.is_file(), f'{path.name}: {target}')
                    if anchor:
                        headings = re.findall(r'^#{1,6} (.+)$', destination.read_text(encoding='utf-8'), re.MULTILINE)
                        slugs = [re.sub(r'[^\w -]', '', title.lower()).replace(' ', '-') for title in headings]
                        self.assertIn(anchor, slugs, f'{path.name}: {link}')

    def test_sensitive_dashboard_regressions(self):
        self.assertIn('logonType:10', self.panels[2]['fail-ips']['query'])
        self.assertIn('4624 OR 4625', self.panels[2]['trend']['query'])
        self.assertIn('172.16.0.0/12', self.panels[2]['public']['query'])
        self.assertNotIn('2001*', self.panels[2]['public']['query'])
        self.assertIn('targetSid:', self.panels[3]['admin-add']['query'])
        self.assertIn('data.win.eventdata.memberSid', self.panels[3]['group-rows']['fields'])
        self.assertIn('data.win.eventdata.subjectLogonId', self.panels[3]['session']['fields'])
        self.assertIn('5140 OR 5145', self.panels[4]['shares']['query'])
        self.assertIn('data.direction:', self.panels[5]['network']['query'])
        self.assertNotIn('data.ioc', self.panels[5]['malware']['query'])
        self.assertNotIn('targetImage', ' '.join(self.panels[6]['tamper']['fields']))
        self.assertIn('soc.command_length >= 500', self.panels[6]['long']['query'])
        self.assertIn('100600 OR 100601', self.panels[4]['impact']['query'])
        self.assertIn('100500 OR 100501', self.panels[6]['log-cleared']['query'])
        self.assertIn('4624 OR 4625', self.panels[2]['internal-trend']['query'])
        self.assertIn('data.win.eventdata.newProcessName', self.panels[6]['process-watch']['query'])
        self.assertNotIn('timeFieldName', self.objects['index-pattern', 'wazuh-soc-vulnerabilities']['attributes'])
        queue = self.objects['search', 'wazuh-soc-00-overview-queue']['attributes']
        self.assertEqual(queue['sort'], [['rule.level', 'desc'], ['timestamp', 'desc']])

    def test_site_profile_changes_vpn_groups_and_severity(self):
        site = dict(self.site, critical_rule_level=14, vpn_networks=['172.20.7.0/24'],
                    privileged_group_sids=['S-1-5-32-544', 'S-1-5-21-1-2-3-512'])
        with TemporaryDirectory() as temp:
            path = Path(temp) / 'site.json'
            path.write_text(json.dumps(site), encoding='utf-8')
            records = build_catalog(read_site(path))
            pages = {page['number']: {item['key']: item['query'] for item in page['panels']} for page in records}
            self.assertEqual(pages[0]['high'], 'rule.level >= 10 AND rule.level < 14')
            self.assertIn('NOT soc.source_ip:("172.20.7.0/24")', pages[2]['internal'])
            self.assertIn('soc.source_ip:("172.20.7.0/24")', pages[2]['vpn'])
            self.assertIn('S-1-5-21-1-2-3-512', pages[3]['admin-add'])
            site['vpn_networks'] = ['172.20.7.5/24']
            path.write_text(json.dumps(site), encoding='utf-8')
            with self.assertRaises(ValueError):
                read_site(path)

    def test_rules_and_configuration(self):
        rules = {rule.get('id'): rule for rule in ET.parse(ROOT / 'rules/local_rules.xml').getroot().findall('rule')}
        self.assertEqual(len(rules), 17)
        self.assertTrue({'100500', '100501', '100600', '100601'} <= rules.keys())
        self.assertEqual(rules['100600'].findtext('mitre/id'), 'T1490')
        self.assertEqual(rules['100200'].findtext('if_sid'), '60228')
        self.assertEqual(rules['100201'].findtext('if_sid'), '61138')
        self.assertEqual(rules['100100'].findtext('if_sid'), '61650')
        self.assertEqual(rules['100300'].findtext('same_field'), 'win.eventdata.ipAddress')
        self.assertEqual(rules['100402'].findtext('if_sid'), '91801')
        dns = re.compile(rules['100100'].findtext('field'))
        self.assertTrue(dns.search('fixture.XYZ.'))
        self.assertFalse(dns.search('fixture.xyz.example'))
        self.assertEqual(ET.parse(ROOT / 'config/agent-windows.example.xml').getroot().tag, 'agent_config')
        policy = json.loads((ROOT / 'config/alerts-retention.json').read_text())['policy']
        self.assertEqual(policy['ism_template'][0]['index_patterns'], ['wazuh-alerts-4.x-*'])
        self.assertNotIn('rollover', json.dumps(policy))
        self.assertTrue(all(int(rid) >= 100000 for rid in rules))

    def test_dql_comparisons_translate_for_indexer_verification(self):
        result = indexer_query('rule.level >= 10 AND rule.level < 12 AND label:"v >= 2"')
        self.assertEqual(result['query_string']['query'], 'rule.level:[10 TO *] AND rule.level:[* TO 12} AND label:"v >= 2"')


if __name__ == '__main__':
    unittest.main()
