import copy
import importlib
import unittest
import test_core

class HardeningTests(test_core.CoreFixture):
    def test_adapter_identifier_cannot_collide_with_artifact_separator(self):
        trust=copy.deepcopy(self.trust);trust['policy']['scopes'][0]['adapter']='filesystem:policy'
        with self.assertRaises(ValueError):self.c.validate_trust(trust)
    def test_monotonic_witness_state_cannot_omit_previous_checkpoint(self):
        try:m=importlib.import_module('oiscal.witness')
        except ImportError:self.fail('Stateful witness not implemented')
        self.reserve();events=self.store.events()
        witness=m.Witness(self.base/'witness.sqlite',self.trust,self.keys['witness'],'witness')
        first=witness.issue(events,now=104)
        again=m.Witness(self.base/'witness.sqlite',self.trust,self.keys['witness'],'witness')
        with self.assertRaises(ValueError):again.issue([],now=105)
        second=again.issue(events,now=105)
        self.assertEqual(second['body']['previous'],self.c.digest(first))
