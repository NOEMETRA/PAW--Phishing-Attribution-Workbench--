"""Small typed view of existing observations; no score or message excerpts."""
import ipaddress
import re
from urllib.parse import urlsplit

from .ml_scorer import HeuristicContentScorer

SCHEMA = 'paw-observations/v1'
DISPLAY_LIMIT = 48
URL_SCAN_LIMIT = 512
CONTENT_TYPES = {
    'urgency_score': 'urgency_phrase',
    'threat_score': 'account_or_payment_phrase',
    'suspicious_patterns': 'reference_or_support_pattern',
    'mixed_languages': 'mixed_language_terms',
    'sender_pattern_score': 'sender_address_pattern',
}
CONTENT_KEYS = {kind: key for key, kind in CONTENT_TYPES.items()}
TERMS = {
    'urgency_phrase': frozenset(HeuristicContentScorer.urgency_words),
    'account_or_payment_phrase': frozenset(HeuristicContentScorer.threat_words),
    'sender_address_pattern': frozenset({'four_or_more_digits', 'multiple_hyphens',
                                         'multiple_dots', 'listed_tld'}),
}
URL_TYPES = frozenset({'ip_in_url', 'non_standard_port', 'long_path',
                       'many_parameters', 'userinfo_in_url', 'hostname_visual_confusable'})
STATES = frozenset({'observed', 'no_matches', 'not_evaluated', 'unavailable', 'partial'})
HOST_RE = re.compile(r'[A-Za-z0-9.-]{1,253}\Z')
URL_REF_RE = re.compile(r'deobfuscation_results\.json#/deobfuscated_artifacts/urls/'
                        r'[0-9]{1,3}/suspicion_indicators/[0-9]{1,2}\Z')


def clean_host(value):
    if not isinstance(value, str) or not value:
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        try:
            as_ascii = value.encode('idna').decode('ascii').lower()
        except UnicodeError:
            return None
        return as_ascii if HOST_RE.fullmatch(as_ascii) else None


def url_host(value):
    if not isinstance(value, str):
        return None
    try:
        parsed = urlsplit(value)
        return clean_host(parsed.hostname) if parsed.scheme in {'http', 'https'} else None
    except ValueError:
        return None


def _group(items, status, truncated=False):
    return {'status': status, 'items': items, 'truncated': truncated}


def extract_observations(headers, deobfuscation, *, deobfuscation_missing=False):
    """Project existing sealed artifacts without modifying or rescoring them."""
    raw = headers.get('ml_score') if isinstance(headers, dict) else None
    evidence = raw.get('evidence') if isinstance(raw, dict) and raw.get('schema_version') == 2 else None
    if isinstance(evidence, dict):
        content_rows = []
        for key, kind in CONTENT_TYPES.items():
            value = evidence.get(key)
            if kind == 'mixed_language_terms':
                count = int(isinstance(value, dict) and bool(value.get('danish_matches'))
                            and bool(value.get('english_matches')))
                markers = []
            elif isinstance(value, list):
                allowed = (HeuristicContentScorer.suspicious_patterns
                           if kind == 'reference_or_support_pattern' else TERMS.get(kind, ()))
                matched = {x for x in value if isinstance(x, str) and x in allowed}
                count = len(matched)
                markers = sorted(matched) if kind in TERMS else []
            else:
                continue
            if count:
                content_rows.append({'type': kind, 'count': count, 'markers': markers,
                                     'ref': 'headers.json#/ml_score/evidence/' + key})
        inputs = raw.get('coverage', {}).get('inputs_present', {}) if isinstance(raw.get('coverage'), dict) else {}
        if content_rows:
            state = 'observed'
        else:
            state = 'no_matches' if isinstance(inputs, dict) and any(value is True for value in inputs.values()) else 'not_evaluated'
        content = _group(content_rows, state)
    else:
        content = _group([], 'not_evaluated' if isinstance(headers, dict) else 'unavailable')

    artifacts = deobfuscation.get('deobfuscated_artifacts') if isinstance(deobfuscation, dict) else None
    candidates = artifacts.get('urls') if isinstance(artifacts, dict) else None
    if not isinstance(candidates, list):
        urls = _group([], 'not_evaluated' if deobfuscation_missing else 'unavailable')
    elif not candidates:
        urls = _group([], 'not_evaluated')
    else:
        url_rows = []
        truncated = len(candidates) > URL_SCAN_LIMIT
        partial = False
        for index, row in enumerate(candidates[:URL_SCAN_LIMIT]):
            if not isinstance(row, dict):
                partial = True
                continue
            partial |= row.get('analysis_status') == 'partial' or row.get('status') != 'completed'
            indicators = row.get('suspicion_indicators')
            if not isinstance(indicators, list):
                partial = True
                continue
            truncated |= len(indicators) > 32
            host = url_host(row.get('network_url'))
            for slot, obs in enumerate(indicators[:32]):
                kind = obs.get('type') if isinstance(obs, dict) else None
                if isinstance(kind, str) and kind in URL_TYPES:
                    if len(url_rows) >= DISPLAY_LIMIT:
                        truncated = True
                        break
                    url_rows.append({'type': kind, 'host': host,
                                     'ref': f'deobfuscation_results.json#/deobfuscated_artifacts/urls/{index}/suspicion_indicators/{slot}'})
            if len(url_rows) >= DISPLAY_LIMIT and truncated:
                break
        urls = _group(url_rows, 'partial' if partial or truncated else
                      'observed' if url_rows else 'no_matches', truncated)
    return minimize_observations({'schema': SCHEMA, 'content': content, 'urls': urls})


def minimize_observations(data):
    """Consumer allowlist: don't forward arbitrary fields, snippets or links."""
    result = {'schema': SCHEMA, 'content': _group([], 'unavailable'), 'urls': _group([], 'unavailable')}
    if not isinstance(data, dict) or data.get('schema') != SCHEMA:
        return result
    for family in ('content', 'urls'):
        group = data.get(family)
        if not isinstance(group, dict) or not isinstance(group.get('items'), list):
            continue
        items = []
        for item in group['items'][:DISPLAY_LIMIT]:
            if not isinstance(item, dict):
                continue
            kind, ref = item.get('type'), item.get('ref')
            if not isinstance(kind, str) or not isinstance(ref, str):
                continue
            if family == 'content':
                count = item.get('count')
                if (kind not in CONTENT_KEYS or ref != 'headers.json#/ml_score/evidence/' + CONTENT_KEYS[kind]
                        or type(count) is not int or count < 1):
                    continue
                markers = item.get('markers')
                markers = markers if isinstance(markers, list) else []
                items.append({'type': kind, 'count': min(count, 64),
                              'markers': sorted({x for x in markers[:64] if isinstance(x, str) and x in TERMS.get(kind, ())}),
                              'ref': ref})
            elif kind in URL_TYPES and URL_REF_RE.fullmatch(ref):
                items.append({'type': kind, 'host': clean_host(item.get('host')), 'ref': ref})
        status = group.get('status')
        truncated = group.get('truncated') is True or len(group['items']) > DISPLAY_LIMIT
        if truncated or len(items) != min(len(group['items']), DISPLAY_LIMIT):
            status = 'partial'
        if not isinstance(status, str) or status not in STATES:
            status = 'unavailable'
        if (status == 'observed' and not items) or (items and status not in {'observed', 'partial'}):
            status = 'partial'
        result[family] = _group(items, status, truncated)
    return result
