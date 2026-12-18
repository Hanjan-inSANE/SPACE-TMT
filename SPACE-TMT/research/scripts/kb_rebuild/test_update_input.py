"""Regression checks for KB snapshot updates. Never write to the source library."""
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
from update_input import BASE, apply, classify, read, validate
from review_updates import additions

def record(key,**changes):
    return {**next(additions([key])),**changes}

class UpdateChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base=read(BASE/'input.json')
        cls.link=['link','review:relation','AUDIT:action','d3f:modifies','D3FEND:Firmware','Review fixture','']

    def build(self,**delta):
        data=apply(dict(self.base),delta)
        changed=validate(data,self.base)
        return data,changed

    def test_frozen(self):
        data,changed=self.build()
        self.assertEqual(len(data['objects']),18634)
        self.assertEqual(len(data['edges']),69197)
        self.assertEqual(data,self.base)
        self.assertFalse(changed)

    def test_alias_sources(self):
        ref='D3FEND:FlightSoftware'
        for name,definition in [('OBSW','An avionics application.'),('Avionics controller',self.base['objects'][ref]['definition']),
                                ('Onboard Guidance Program','Software executing flight control on an avionics processor.')]:
            with self.subTest(name=name):
                data,changed=self.build(objects=[record('synonym',name=name,definition=definition)])
                projected,aliases=classify(data,changed)
                self.assertEqual(aliases,{'AUDIT:synonym':ref})
                self.assertEqual(projected['objects']['AUDIT:synonym']['name'],'Flight Software')
                self.assertEqual(data['objects']['AUDIT:synonym']['name'],name)

    def test_false_alias(self):
        data,changed=self.build(objects=[record('synonym',definition='Ground software simulates flight control running on avionics.')])
        self.assertFalse(classify(data,changed)[1])
        for ref in ('AUDIT:synonym','BAD:id','ATTACK:T1005','AEROGND:GFG:Mission Management'):
            with self.subTest(ref=ref),self.assertRaisesRegex(ValueError,'equivalence'):
                self.build(objects=[record('synonym',same_as=ref)])

    def test_valid_evidence(self):
        data,changed=self.build(objects=[record('action')],edges=[self.link])
        self.assertEqual(changed,{'AUDIT:action'})
        self.assertIn(self.link,data['edges'])

    def test_invalid_evidence(self):
        for text in ('','Reads the firmware without changing the image.', 'The firmware must not be modified.',
                     'The firmware cannot be changed.', 'Changes a report. Reads the firmware.',
                     'The service is a reader of firmware.','Modification of firmware is prevented.'):
            with self.subTest(text=text),self.assertRaisesRegex(ValueError,'description|disagree|affected asset'):
                self.build(objects=[record('action',definition=text)],edges=[self.link])

    def test_link_identity(self):
        for edge in (self.link[:5],self.link[:4]+['UNKNOWN']+self.link[5:],self.link[:5]+['',''],
                     self.link[:2]+['D3FEND:Firmware','d3f:modifies','AUDIT:action']+self.link[5:]):
            with self.subTest(edge=edge),self.assertRaises(ValueError):
                self.build(objects=[record('action')],edges=[edge])
        with self.assertRaisesRegex(ValueError,'duplicate'):
            self.build(edges=[self.link,self.link])

    def test_hierarchy(self):
        a,b=self.base['parents'][0]
        with self.assertRaisesRegex(ValueError,'cycle'):
            self.build(parents=[[b,a]])
        for z in (a,'ATTACK:T1005','unknown'):
            with self.subTest(z=z),self.assertRaisesRegex(ValueError,'parent'):
                self.build(parents=[[a,z]])
        data,_=self.build(parents=[[a,b]])
        self.assertEqual(data,self.base)

    def test_refs(self):
        with self.assertRaisesRegex(ValueError,'groups'):
            self.build(remove_objects=['AEROGND:GFG:Mission Management'])
        with self.assertRaisesRegex(ValueError,'replacement'):
            self.build(remove_objects=['ATTACK:G0040'])
        with self.assertRaisesRegex(ValueError,'equivalence'):
            self.build(objects=[record('synonym',same_as='D3FEND:Firmware')],remove_objects=['D3FEND:Firmware'])
        with self.assertRaisesRegex(ValueError,'cycle'):
            self.build(objects=[record('exact',replaced_by='AUDIT:synonym'),record('synonym',replaced_by='AUDIT:exact')])

    def test_removal_and_replay(self):
        delta=dict(objects=[record('action'),record('variant')],
                   edges=[self.link[:4]+['AUDIT:variant']+self.link[5:]],
                   parents=[['AUDIT:variant','D3FEND:Firmware']])
        data,_=self.build(**delta)
        self.assertEqual(apply(dict(data),delta),data)
        self.assertEqual(apply(data,dict(remove_objects=['AUDIT:variant','AUDIT:action'])),self.base)

    def test_invalid_delta_in_place(self):
        for delta in (dict(objects=[{}]),dict(objects=[record('role')],remove_edges=[['link','missing']]),
                      dict(remove_objects=['ATTACK:T1005']*2),dict(parents=[['A']]),dict(unexpected=[])):
            data=dict(self.base)
            with self.subTest(delta=delta),self.assertRaises(ValueError):apply(data,delta)
            self.assertEqual(data,self.base)

if __name__=='__main__':unittest.main()
