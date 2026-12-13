"""Build deterministic OpenSearch Dashboards saved objects and panel references."""

import argparse
from base64 import b64encode
from ipaddress import ip_network
from itertools import groupby
import json
from pathlib import Path
import re

from catalog import TIME, build_catalog


ROOT = Path(__file__).resolve().parents[1]
SOURCES = {
    'alerts': ('wazuh-alerts-*', TIME),
    'monitoring': ('wazuh-monitoring-*', 'timestamp'),
    'vulnerabilities': ('wazuh-states-vulnerabilities-*', None),
}
OUT_NAME = 'wazuh-soc.ndjson'
LOGO_KEY = 'gnncyber-logo'
LOGO_PATH = ROOT / 'dashboards/assets/gnncyber-logo.png'
REFERENCE = 'kibanaSavedObjectMeta.searchSourceJSON.index'
MIGRATIONS = {'dashboard': '7.9.3', 'search': '7.9.3', 'visualization': '7.10.0'}


def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(',', ':'), allow_nan=False)


def read_site(path):
    site = json.loads(path.read_text(encoding='utf-8'))
    expected = {'critical_rule_level', 'internal_networks', 'vpn_networks', 'privileged_group_sids'}
    if not isinstance(site, dict) or site.keys() != expected:
        raise ValueError(f'Site profile requires exactly: {", ".join(sorted(expected))}')
    level = site['critical_rule_level']
    if type(level) is not int or not 11 <= level <= 16:
        raise ValueError('critical_rule_level must be an integer from 11 to 16')
    for key in ('internal_networks', 'vpn_networks'):
        values = site[key]
        if not isinstance(values, list) or len(values) > 100 or any(not isinstance(value, str) for value in values):
            raise ValueError(f'{key} must be a list of up to 100 CIDR strings')
        site[key] = list(dict.fromkeys(str(ip_network(value)) for value in values))
    if not site['internal_networks']:
        raise ValueError('internal_networks must contain at least one CIDR')
    sids = site['privileged_group_sids']
    if not isinstance(sids, list) or not sids or len(sids) > 100 or not all(
        isinstance(sid, str) and re.fullmatch(r'S-1-[0-9]+(?:-[0-9]+)+', sid) for sid in sids
    ):
        raise ValueError('privileged_group_sids must contain between 1 and 100 Windows SIDs')
    site['privileged_group_sids'] = list(dict.fromkeys(sids))
    return site


def obj(kind, key, attributes, references=()):
    saved = {'type': kind, 'id': 'wazuh-soc-' + key, 'attributes': attributes, 'references': list(references)}
    if kind in MIGRATIONS:
        saved['migrationVersion'] = {kind: MIGRATIONS[kind]}
    return saved


def ref(name, kind, key):
    return {'name': name, 'type': kind, 'id': 'wazuh-soc-' + key}


def meta(query='', source=None):
    search = {'query': {'language': 'kuery', 'query': query}, 'filter': []}
    if source:
        search['indexRefName'] = REFERENCE
    return {'searchSourceJSON': encode(search)}


def index_patterns(catalog):
    for key, (title, time) in SOURCES.items():
        names = set()
        if time:
            names.add(time)
        for page in catalog:
            for panel in page['panels']:
                if panel['source'] != key:
                    continue
                names.update(panel['fields'])
                if panel['distinct']:
                    names.add(panel['distinct'])
                query = re.sub(r'"[^"]*"', '""', panel['query'])
                names.update(re.findall(r'(?<![\w.])([A-Za-z][\w.]+)(?=\s*[:<>])', query))
        fields = []
        for name in sorted(names):
            if name == time:
                field_type, es_type = 'date', 'date'
            elif name in {'rule.level', 'soc.command_length', 'vulnerability.score.base'}:
                field_type, es_type = 'number', 'float' if name == 'vulnerability.score.base' else 'integer'
            elif name in {'soc.source_ip', 'soc.destination_ip'}:
                field_type, es_type = 'ip', 'ip'
            else:
                field_type, es_type = 'string', 'keyword'
            fields.append(dict(name=name, type=field_type, esTypes=[es_type], count=0,
                               scripted=False, searchable=True, aggregatable=True, readFromDocValues=True))
        attrs = {'title': title, 'fields': encode(fields), 'fieldFormatMap': '{}'}
        if time:
            attrs['timeFieldName'] = time
        yield obj('index-pattern', key, attrs)


def aggregation(key, kind, schema, **params):
    return dict(id=str(key), enabled=True, type=kind, schema=schema, params=params)


def visualization(key, title, description, kind, aggs, params, query='', source=None):
    state = {'title': title, 'type': kind, 'params': params, 'aggs': aggs}
    refs = [ref(REFERENCE, 'index-pattern', source)] if source else []
    return obj('visualization', key, {
        'title': title, 'description': description, 'visState': encode(state),
        'uiStateJSON': '{}', 'kibanaSavedObjectMeta': meta(query, source), 'version': 1,
    }, refs)


def panel_object(key, prefix, entry):
    title = f'{prefix} · {entry["title"]}'
    kind, source, fields, query = (entry[name] for name in ('kind', 'source', 'fields', 'query'))
    time = SOURCES[source][1]
    if kind == 'search':
        columns = ([time] if time else []) + list(fields)
        sort_fields = entry['sort'] or (time or 'vulnerability.score.base',)
        return obj('search', key, {
            'title': title, 'description': entry['note'], 'columns': columns,
            'sort': [[field, 'desc'] for field in sort_fields],
            'kibanaSavedObjectMeta': meta(query, source), 'hits': 0, 'version': 1,
        }, [ref(REFERENCE, 'index-pattern', source)])

    count = (aggregation(1, 'cardinality', 'metric', field=entry['distinct'], customLabel=entry['label'])
             if entry['distinct'] else aggregation(1, 'count', 'metric', customLabel=entry['label']))
    aggs = [count]
    params = {'perPage': 10, 'showPartialRows': False, 'showTotal': False}
    vis_kind = 'table'
    if kind == 'metric':
        vis_kind = 'metric'
        params = {'addTooltip': True, 'addLegend': False, 'type': 'metric',
                  'metric': {'labels': {'show': True}, 'style': {'fontSize': 38}, 'colorSchema': 'Green to Red',
                             'metricColorMode': 'None', 'percentageMode': False, 'useRanges': False,
                             'colorsRange': [{'from': 0, 'to': 10000}]}}
    elif kind == 'line':
        vis_kind = 'line'
        params = {'type': 'line', 'addTooltip': True, 'addLegend': bool(fields), 'legendPosition': 'right',
                  'categoryAxes': [{'id': 'CategoryAxis-1', 'type': 'category', 'position': 'bottom', 'show': True, 'scale': {'type': 'linear'}, 'labels': {'show': True, 'filter': True}, 'title': {}}],
                  'valueAxes': [{'id': 'ValueAxis-1', 'name': 'LeftAxis-1', 'type': 'value', 'position': 'left', 'show': True, 'scale': {'type': 'linear', 'mode': 'normal', 'setYExtents': False}, 'labels': {'show': True}, 'title': {'text': entry['label']}}],
                  'seriesParams': [{'show': True, 'type': 'line', 'mode': 'normal', 'data': {'id': '1', 'label': entry['label']}, 'valueAxis': 'ValueAxis-1', 'drawLinesBetweenPoints': True, 'showCircles': False}]}
        aggs.append(aggregation(2, 'date_histogram', 'segment', field=time,
                                interval=entry['interval'], min_doc_count=0, extended_bounds={}))
        if fields:
            aggs.append(aggregation(3, 'terms', 'group', field=fields[0], size=10, order='desc', orderBy='1'))
    else:
        if kind == 'last':
            aggs.extend((aggregation(2, 'min', 'metric', field=time, customLabel='İlk sinyal'),
                         aggregation(3, 'max', 'metric', field=time, customLabel='Son sinyal')))
        for index, field in enumerate(fields):
            aggs.append(aggregation(4 + index, 'terms', 'bucket', field=field, size=15 if index == 0 else 8,
                                    order='desc', orderBy='1', missingBucket=False, otherBucket=False))
    return visualization(key, title, entry['note'], vis_kind, aggs, params, query, source)


def dash_key(page):
    return f'{page["number"]:02}-{page["slug"]}'


def dash_title(page):
    return f'SOC {page["number"]:02} | {page["title"]}'


def logo_panel():
    embedded_png = b64encode(LOGO_PATH.read_bytes()).decode('ascii')
    markdown = (
        f'---\n\n[![GNNcyber](data:image/png;base64,{embedded_png})](https://gnn.tr)  \n'
        '###### **GNNcyber** | Managed Detection & Compliance (`gnn.tr`)'
    )
    return visualization(LOGO_KEY, 'GNNcyber', 'Managed Detection & Compliance', 'markdown', [],
                         {'markdown': markdown, 'fontSize': 8, 'openLinksInNewTab': False})


def make_export(catalog, site):
    records = list(index_patterns(catalog))
    logo = logo_panel()
    records.append(logo)
    for page in catalog:
        key = dash_key(page)
        source_notes = []
        if page['slug'] == 'rdp' and not site['vpn_networks']:
            source_notes.append('VPN ağları tanımlı değil. VPN panellerinde doğrulanmış `soc.source_zone:vpn` etiketi gerekir.')
        if page['slug'] in ('rdp', 'threat-intelligence', 'execution', 'telemetry'):
            source_notes.append('`soc.*` alanları SOC zenginleştirme pipeline’ı tarafından üretilir.')
        source_notes.extend(f'**{item["title"]}.** {item["note"]}' for item in page['panels'] if item['note'])
        content = page['intro']
        if source_notes:
            content += '\n\n' + '\n'.join('- ' + note for note in source_notes)
        guide = visualization(key + '-navigation', dash_title(page), page['intro'], 'markdown', [],
                              {'markdown': content, 'fontSize': 10, 'openLinksInNewTab': False})
        data_panels = [panel_object(key + '-' + entry['key'], f'SOC {page["number"]:02}', entry) for entry in page['panels']]
        panels = [guide, *data_panels, logo]
        records.extend([guide, *data_panels])
        panel_kinds = ['guide', *(item['kind'] for item in page['panels']), 'logo']
        metric_widths = {}
        for kind, group in groupby(enumerate(panel_kinds), key=lambda pair: pair[1]):
            if kind == 'metric':
                remaining = [index for index, _ in group]
                for start in range(0, len(remaining), 4):
                    row = remaining[start:start + 4]
                    metric_widths.update((index, 48 // len(row)) for index in row)
        positions = []
        references = []
        header_height = 5 + (len(source_notes) + 1) // 3
        headers = {
            'logo': {'x': 0, 'y': 0, 'w': 9, 'h': header_height},
            'guide': {'x': 9, 'y': 0, 'w': 39, 'h': header_height},
        }
        x, y, row_height = 0, header_height, 0
        for index, saved in enumerate(panels):
            kind = panel_kinds[index]
            if kind in headers:
                grid = headers[kind]
            else:
                width, height = {'metric': (metric_widths.get(index, 12), 7), 'search': (48, 15),
                                 'line': (48, 13), 'last': (24, 13), 'table': (24, 13)}[kind]
                if x + width > 48:
                    x, y, row_height = 0, y + row_height, 0
                grid = {'x': x, 'y': y, 'w': width, 'h': height}
                x, row_height = x + width, max(row_height, height)
            panel_index = str(index + 1)
            ref_name = f'panel_{index}'
            positions.append({'panelIndex': panel_index, 'panelRefName': ref_name, 'version': '2.19.6',
                              'gridData': {'i': panel_index, **grid},
                              'embeddableConfig': {'hidePanelTitles': kind in headers}})
            references.append({'name': ref_name, 'type': saved['type'], 'id': saved['id']})
        records.append(obj('dashboard', key, {
            'title': dash_title(page), 'description': page['intro'], 'hits': 0, 'version': 1,
            'panelsJSON': encode(positions), 'optionsJSON': encode({'useMargins': True, 'hidePanelTitles': False}),
            'kibanaSavedObjectMeta': meta(), 'timeRestore': True, 'timeFrom': 'now-24h', 'timeTo': 'now',
            'refreshInterval': {'pause': True, 'value': 60000},
        }, references))
    return records


def render_docs(page):
    dashboard_number = page['number']
    patterns = ', '.join(f'`{pattern}`' for pattern in dict.fromkeys(SOURCES[item['source']][0] for item in page['panels']))
    lines = [f'# SOC Dashboard-{dashboard_number} — {page["title"]} (Production Template)', '',
             f'**Index pattern:** {patterns}', '**Time range:** `Last 24 hours` (default; override per investigation)',
             '**Query language:** **DQL**', '', f'> Dashboard-{dashboard_number} purpose: {page["intro"]}', '',
             'Bu dosya `scripts/catalog.py` üzerinden üretilir.', '', '---', '']
    names = {'search': 'Saved Search (Discover)', 'metric': 'Metric', 'line': 'Line Chart',
             'table': 'Data Table', 'last': 'Data Table'}
    categories = ('KPI', 'Auth', 'RDP', 'Privilege', 'Persistence', 'TI', 'Execution', 'Exposure', 'Telemetry')
    metric_names = {'count': 'Count', 'cardinality': 'Unique Count', 'min': 'Min', 'max': 'Max'}
    for number, entry in enumerate(page['panels'], 1):
        index, time = SOURCES[entry['source']]
        kind = entry['kind']
        saved = panel_object(entry['key'], f'SOC {dashboard_number:02}', entry)['attributes']
        aggs = json.loads(saved['visState'])['aggs'] if kind != 'search' else []
        lines += [f'## Panel {number} — SOC | {categories[dashboard_number]} | {entry["title"]}', '',
                  f'**Purpose:** {entry["title"]} görünümünü sağlar.', '', '**DQL**', '```dql',
                  entry['query'] or '*', '```', '', f'**Visualization:** {names[kind]}', '', '**Metrics**']
        for metric in (agg for agg in aggs if agg['schema'] == 'metric'):
            params = metric['params']
            metric_field = f' on `{params["field"]}`' if 'field' in params else ''
            lines.append(f'- `{metric_names[metric["type"]]}`{metric_field} → `{params["customLabel"]}`')
        if kind == 'search':
            lines.append('- Ham olay satırları.')
        lines += ['', '**Buckets**']
        for bucket in (agg for agg in aggs if agg['schema'] != 'metric'):
            params = bucket['params']
            if bucket['type'] == 'date_histogram':
                lines.append(f'- Date Histogram → `{params["field"]}` · hedef `{params["interval"]}`')
            else:
                lines.append(f'- Terms → `{params["field"]}` · ilk `{params["size"]}` · azalan sayım/ölçüm')
        if kind in ('metric', 'search'):
            lines.append('- Yok.')
        if kind == 'search':
            lines.append('- Sütunlar ' + ', '.join(f'`{field}`' for field in saved['columns']))
            lines.append('- Sıralama ' + ', '.join(f'`{field}` azalan' for field, _ in saved['sort']))
        lines += ['', '**SOC notes**', f'- Kaynak `{index}`' + (f' · zaman alanı `{time}`.' if time else ' · anlık envanter.')]
        if entry['note']:
            lines.append('- ' + entry['note'])
        lines += ['- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.', '', '---', '']
    lines += [f'END OF DASHBOARD-{dashboard_number} TEMPLATE', '']
    return '\n'.join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--site', type=Path, default=ROOT / 'config/site.example.json')
    parser.add_argument('--output', type=Path, default=ROOT / 'dashboards/exports' / OUT_NAME)
    parser.add_argument('--with-docs', action='store_true', help='Also render the panel references using the example site profile')
    parser.add_argument('--check', action='store_true', help='Verify generated files without editing them')
    args = parser.parse_args()
    if args.with_docs and args.site.resolve() != ROOT / 'config/site.example.json':
        parser.error('--with-docs requires the example site profile')
    if (args.site.resolve() != ROOT / 'config/site.example.json'
            and args.output.resolve() == ROOT / 'dashboards/exports' / OUT_NAME):
        parser.error('provide a separate --output path for a private site profile')
    try:
        site = read_site(args.site)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    catalog = build_catalog(site)
    records = make_export(catalog, site)
    products = {args.output: '\n'.join(encode(record) for record in records) + '\n'}
    if args.with_docs:
        products.update({ROOT / 'dashboards' / page['legacy']: render_docs(page) for page in catalog})
    for path, content in products.items():
        if args.check:
            if not path.is_file() or path.read_text(encoding='utf-8') != content:
                parser.exit(1, f'Stale or missing generated file: {path}\n')
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding='utf-8', newline='\n')
    print(f'{len(catalog)} dashboards, {sum(len(page["panels"]) for page in catalog)} data panels, {len(records)} saved objects')


if __name__ == '__main__':
    main()
