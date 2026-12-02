"""Report Wazuh data availability and field compatibility with read-only requests."""

import argparse
import base64
import json
import os
from pathlib import Path
import re
import ssl
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener

from build_dashboards import ROOT, SOURCES, read_site
from catalog import SYSMON, build_catalog, events


FIELDS = {
    'alerts': {'timestamp': 'date', 'agent.id': 'keyword', 'agent.name': 'keyword', 'rule.level': 'integer',
               'rule.groups': 'keyword', 'data.win.system.eventID': 'keyword', 'soc.source_ip': 'ip',
               'soc.destination_ip': 'ip', 'soc.command_length': 'integer', 'soc.dns_name': 'keyword'},
    'monitoring': {'timestamp': 'date', 'id': 'keyword', 'status': 'keyword'},
    'vulnerabilities': {'agent.id': 'keyword', 'agent.name': 'keyword', 'vulnerability.id': 'keyword',
                        'vulnerability.severity': 'keyword', 'vulnerability.score.base': 'float'},
}
PROBES = {
    'Security': 'data.win.system.channel:Security',
    'System': 'data.win.system.channel:System',
    'Sysmon': SYSMON,
    'PowerShell': events(4104),
    'FIM': 'rule.groups:syscheck',
    'SCA': 'rule.groups:sca',
    'Linux auth': 'rule.groups:(sshd OR sudo OR pam)',
    'Network direction': 'rule.groups:firewall AND data.direction:*',
    'Cloud': 'rule.groups:(aws OR azure OR gcp OR office365)',
    'Normalized source IP': 'soc.source_ip:*',
    'Normalized command length': 'soc.command_length:*',
}


def indexer_query(dql):
    """Translate this catalog's integer comparisons for the REST query-string API."""
    def range_term(match):
        field, operator, value = match.groups()
        boundary = '[' if '=' in operator else '{'
        if operator.startswith('>'):
            return f'{field}:{boundary}{value} TO *]'
        return f'{field}:[* TO {value}{"]" if operator == "<=" else "}"}'

    fragments = re.split(r'("[^"]*")', dql)
    for position in range(0, len(fragments), 2):
        fragments[position] = re.sub(r'([\w.]+)\s*(>=|<=|>|<)\s*(\d+)', range_term, fragments[position])
    return {'query_string': {'query': ''.join(fragments), 'analyze_wildcard': True}}


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def run(base, ca, site, verify_queries):
    headers = {'Content-Type': 'application/json'}
    user, password = os.getenv('SOC_INDEXER_USER'), os.getenv('SOC_INDEXER_PASSWORD')
    if bool(user) != bool(password):
        raise ValueError('set both SOC_INDEXER_USER and SOC_INDEXER_PASSWORD')
    if user:
        headers['Authorization'] = 'Basic ' + base64.b64encode(f'{user}:{password}'.encode()).decode()
    context = ssl.create_default_context(cafile=ca)
    client = build_opener(HTTPSHandler(context=context), NoRedirect())

    def request(path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        req = Request(base.rstrip('/') + path, data=data, headers=headers)
        with client.open(req, timeout=15) as response:
            return json.load(response)

    def count(index, time, query=None):
        filters = [{'range': {time: {'gte': 'now-24h', 'lte': 'now'}}}] if time else []
        if query:
            filters.append(indexer_query(query))
        return request(f'/{index}/_count', {'query': {'bool': {'filter': filters}}})['count']

    report = {'sources': {}, 'signals_last_24h': {}, 'query_errors': {}}
    for name, (index, time) in SOURCES.items():
        required = FIELDS[name]
        try:
            caps = request(f'/{index}/_field_caps?fields={",".join(required)}')['fields']
            mismatches = {field: sorted(caps.get(field, {})) for field, expected in required.items()
                          if set(caps.get(field, {})) != {expected}}
            report['sources'][name] = {'documents': count(index, time), 'field_mismatches': mismatches}
        except HTTPError as error:
            report['sources'][name] = {'http_status': error.code}
    index, time = SOURCES['alerts']
    if 'documents' in report['sources']['alerts']:
        for name, query in PROBES.items():
            try:
                report['signals_last_24h'][name] = count(index, time, query)
            except HTTPError as error:
                report['query_errors'][name] = error.code
    if verify_queries:
        for page in build_catalog(site):
            for item in page['panels']:
                index, time = SOURCES[item['source']]
                name = f'{page["number"]:02}-{page["slug"]}/{item["key"]}'
                try:
                    count(index, time, item['query'])
                except HTTPError as error:
                    report['query_errors'][name] = error.code
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return int(bool(report['query_errors']) or any('documents' not in source or source['field_mismatches']
                                                   for source in report['sources'].values()))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--url', required=True)
    parser.add_argument('--ca', help='Path to the CA certificate for the indexer')
    parser.add_argument('--site', type=Path, default=ROOT / 'config/site.example.json')
    parser.add_argument('--verify-queries', action='store_true')
    args = parser.parse_args()
    url = urlsplit(args.url)
    if (url.scheme != 'https' or not url.hostname or url.username or url.password
            or url.query or url.fragment):
        parser.error('provide an HTTPS indexer URL without credentials, query or fragment')
    try:
        result = run(args.url, args.ca, read_site(args.site), args.verify_queries)
    except (OSError, URLError, ValueError) as error:
        parser.exit(2, f'Preflight failed: {error}\n')
    raise SystemExit(result)
