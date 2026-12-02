"""Validate all generated query strings and exercise fixtures in local OpenSearch."""

import argparse
import json
from pathlib import Path
import sys
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen
from uuid import uuid4


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
from check_sources import indexer_query


def read(path):
    return json.loads((ROOT / path).read_text(encoding='utf-8'))


def call(base, method, path, payload=None):
    data = None if payload is None else json.dumps(payload).encode('utf-8')
    request = Request(base.rstrip('/') + path, data=data, method=method,
                      headers={'Content-Type': 'application/json'})
    try:
        with urlopen(request, timeout=30) as response:
            return json.load(response)
    except HTTPError as error:
        raise RuntimeError(f'{method} {path} returned {error.code}: {error.read().decode()}') from error


def event(event_id, *, provider='Microsoft-Windows-Security-Auditing', channel='Security', **details):
    return {'timestamp': '2026-01-01T10:00:00Z', 'agent': {'id': '001', 'name': 'fixture-pc'},
            'data': {'win': {'system': {'eventID': str(event_id), 'channel': channel, 'providerName': provider},
                             'eventdata': details}}}


def exercise(base):
    suffix = uuid4().hex
    index = f'wazuh-soc-validation-fixtures-{suffix}'
    pipeline = f'wazuh-soc-validation-context-{suffix}'
    saved = [json.loads(row) for row in (ROOT / 'dashboards/exports/wazuh-soc.ndjson').read_text(encoding='utf-8').splitlines()]
    queries = {item['id']: json.loads(item['attributes']['kibanaSavedObjectMeta']['searchSourceJSON'])['query']['query']
               for item in saved if item['type'] in {'search', 'visualization'}}
    mapping = read('config/alerts-soc-mapping.json')
    mapping['dynamic_templates'] = [{'strings_as_keyword': {'match_mapping_type': 'string', 'mapping': {'type': 'keyword'}}}]
    mapping['properties'].update({'timestamp': {'type': 'date'}, 'rule': {'properties': {'level': {'type': 'integer'}}},
                                  'vulnerability': {'properties': {'score': {'properties': {'base': {'type': 'float'}}}}}})
    call(base, 'PUT', f'/{index}', {'mappings': mapping, 'settings': {'number_of_replicas': 0}})
    pipeline_created = False
    try:
        call(base, 'PUT', f'/_ingest/pipeline/{pipeline}', read('config/alerts-soc-pipeline.json'))
        pipeline_created = True
        simulated = call(base, 'POST', f'/_ingest/pipeline/{pipeline}/_simulate?verbose=true', {'docs': [
            {'_source': event(4688, newProcessName=r'C:\Program Files\Example\Example.exe', commandLine='x' * 500)}]})
        result = simulated['docs'][0]['processor_results'][0]
        assert result['status'] == 'success', result
        assert result['doc']['_source']['soc']['command_length'] == 500, result

        sysmon = {'provider': 'Microsoft-Windows-Sysmon', 'channel': 'Microsoft-Windows-Sysmon/Operational'}
        fixtures = {
            'rdp-fail': event(4625, logonType='10', targetUserName='analyst', ipAddress='8.8.4.4'),
            'ordinary-fail': event(4625, logonType='3', targetUserName='analyst', ipAddress='8.8.4.4'),
            'rdp-public': event(4624, logonType='10', targetUserName='analyst', ipAddress='8.8.8.8'),
            'rdp-public-v6': event(4624, logonType='10', targetUserName='analyst', ipAddress='2001:4860::8888'),
            'rdp-private': event(4624, logonType='10', targetUserName='analyst', ipAddress='172.31.0.42'),
            'rdp-loopback': event(4624, logonType='10', targetUserName='analyst', ipAddress='::1'),
            'rdp-no-ip': event(4624, logonType='10', targetUserName='analyst', ipAddress='invalid'),
            'rdp-machine': event(4624, logonType='10', targetUserName='WORKSTATION$', ipAddress='8.8.8.8'),
            'admin-group': event(4732, targetSid='S-1-5-32-544', memberSid='S-1-5-21-1-2-3-500'),
            'ordinary-group': event(4732, targetSid='S-1-5-32-545', memberSid='S-1-5-21-1-2-3-500'),
            'short-command': event(4688, newProcessName='fixture.exe', commandLine='x' * 499),
            'long-command': event(4688, newProcessName='fixture.exe', commandLine='x' * 500),
            'sysmon-tamper': event(25, **sysmon, image='fixture.exe'),
            'other-provider': event(25, image='fixture.exe'),
            'dns-watch': event(22, **sysmon, queryName='fixture.XYZ.'),
            'dns-other': event(22, **sysmon, queryName='fixture.example'),
            'ti-positive': {'rule': {'id': '87105', 'level': 12}, 'data': {'integration': 'virustotal'}},
            'ti-negative': {'rule': {'id': '87104', 'level': 3}, 'data': {'integration': 'virustotal'}},
        }
        for key, value in fixtures.items():
            call(base, 'PUT', f'/{index}/_doc/{key}?pipeline={pipeline}', value)
        call(base, 'POST', f'/{index}/_refresh')
        outcomes = {
            '02-rdp-fail-ips': {'rdp-fail'},
            '02-rdp-public': {'rdp-public', 'rdp-public-v6'},
            '03-identity-admin-add': {'admin-group'},
            '05-threat-intelligence-ioc': {'ti-positive'},
            '05-threat-intelligence-dns': {'dns-watch'},
            '06-execution-long': {'long-command'},
            '06-execution-tamper': {'sysmon-tamper'},
        }
        for name, query in queries.items():
            if not query:
                continue
            result = call(base, 'POST', f'/{index}/_search', {'size': 100, 'query': indexer_query(query)})
            expected = outcomes.get(name.removeprefix('wazuh-soc-'))
            if expected is not None:
                found = {hit['_id'] for hit in result['hits']['hits']}
                assert found == expected, (name, found, expected)
        print(f'{sum(bool(value) for value in queries.values())} queries executed, {len(outcomes)} fixture outcomes verified')
    finally:
        call(base, 'DELETE', f'/{index}')
        if pipeline_created:
            call(base, 'DELETE', f'/_ingest/pipeline/{pipeline}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--url', default='http://127.0.0.1:9200')
    args = parser.parse_args()
    address = urlsplit(args.url)
    if (address.hostname not in ('127.0.0.1', 'localhost', '::1') or address.scheme != 'http'
            or address.username or address.password or address.path not in ('', '/') or address.query or address.fragment):
        parser.error('use an isolated, disposable loopback OpenSearch endpoint')
    exercise(args.url)
