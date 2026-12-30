import unittest
from pathlib import Path
from oiscal import core

class VectorTests(unittest.TestCase):
    def test_public_vector_signatures_digests_and_mixed_adapters(self):
        path=Path(__file__).resolve().parents[1]/'vectors/public-v2.json'
        vector=core.loads(path.read_bytes())
        self.assertEqual(core.verify_events(vector['events'],vector['trust'],vector['checkpoint']),vector['expected'])
        self.assertEqual(core.canonical(vector['events'][0]).decode(),vector['canonical_first_event_utf8'])
        self.assertEqual(core.digest(vector['events'][0]),vector['first_event_sha256'])
        self.assertNotIn(b'PRIVATE KEY',path.read_bytes())
    def test_canonical_unicode_and_integer_vector(self):
        self.assertEqual(core.canonical({'é':1,'a':True,'z':[None,'line\nbreak']}),b'{"a":true,"z":[null,"line\\nbreak"],"\\u00e9":1}')
