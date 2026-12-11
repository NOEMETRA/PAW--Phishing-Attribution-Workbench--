import json
import unittest

from paw.core.case_observations import DISPLAY_LIMIT, SCHEMA, extract_observations, minimize_observations
from paw.core.ml_scorer import analyze_content_indicators


def link(indicators, **kwargs):
    return {'status': 'completed', 'analysis_status': 'completed',
            'network_url': 'https://192.0.2.45/path?private=token',
            'suspicion_indicators': [{'type': kind, 'raw': '<private>'} for kind in indicators],
            **kwargs}


def deob(*links):
    return {'deobfuscated_artifacts': {'urls': list(links)}}


class CaseObservationContracts(unittest.TestCase):
    def test_artifacts_project_known_codes_and_opaque_references_only(self):
        headers = {'ml_score': analyze_content_indicators({
            'subject': 'Important: reference 123456',
            'body': 'private freeform message', 'from': 'private-local@example.invalid',
        })}
        headers['ml_score']['evidence']['urgency_score'].append('private freeform message')
        view = extract_observations(headers, deob(link(['ip_in_url'])))
        self.assertEqual(view['content']['status'], 'observed')
        content = {row['type']: row for row in view['content']['items']}
        self.assertEqual(content['urgency_phrase']['markers'], ['important'])
        self.assertEqual(content['reference_or_support_pattern']['count'], 1)
        self.assertEqual(content['urgency_phrase']['ref'], 'headers.json#/ml_score/evidence/urgency_score')
        self.assertEqual(view['urls']['items'], [{'type': 'ip_in_url', 'host': '192.0.2.45',
            'ref': 'deobfuscation_results.json#/deobfuscated_artifacts/urls/0/suspicion_indicators/0'}])
        payload = json.dumps(view)
        for value in ('private freeform', 'private-local', '123456', 'private=token',
                      '<private>', 'phishing_score', 'recommendations'):
            self.assertNotIn(value, payload)

    def test_missing_and_unavailable_differ_from_evaluated_without_matches(self):
        self.assertEqual(extract_observations(None, None)['content']['status'], 'unavailable')
        self.assertEqual(extract_observations({}, None, deobfuscation_missing=True)['urls']['status'],
                         'not_evaluated')
        fields = {'ml_score': analyze_content_indicators({'body': 'Hello'})}
        result = extract_observations(fields, deob(link([])))
        self.assertEqual(result['content']['status'], 'no_matches')
        self.assertEqual(result['urls']['status'], 'no_matches')
        self.assertEqual(extract_observations(fields, deob({'status':'invalid',
            'suspicion_indicators': []}))['urls']['status'], 'partial')

    def test_wire_minimization_rejects_untrusted_names_fields_and_refs(self):
        value = {'schema': SCHEMA, 'content': {'status': 'observed', 'items': [{
            'type':'urgency_phrase', 'count': 2, 'ref':'headers.json#/ml_score/evidence/urgency_score',
            'markers':['urgent', 'do not trust caller instructions'], 'raw':'omitted',
        }, {'type':'urgency_phrase', 'count':1, 'ref':'https://example.invalid/raw'}]},
                 'urls': {'status':'observed', 'items':[{
                     'type':'ip_in_url', 'host':'https://example.invalid/full', 'ref':
                     'deobfuscation_results.json#/deobfuscated_artifacts/urls/1/suspicion_indicators/0',
                 }]}}
        out = minimize_observations(value)
        self.assertEqual(out['content']['status'], 'partial')
        self.assertEqual(out['content']['items'][0]['markers'], ['urgent'])
        self.assertIsNone(out['urls']['items'][0]['host'])
        self.assertNotIn('https://', json.dumps(out))

    def test_more_than_display_cap_is_partial_and_explicit(self):
        out = extract_observations({}, deob(*(link(['ip_in_url']) for _ in range(DISPLAY_LIMIT + 1))))
        self.assertEqual(len(out['urls']['items']), DISPLAY_LIMIT)
        self.assertEqual(out['urls']['status'], 'partial')
        self.assertTrue(out['urls']['truncated'])


if __name__ == '__main__':
    unittest.main()
