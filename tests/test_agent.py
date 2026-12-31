import unittest
from agent import analyze
class Tests(unittest.TestCase):
    def test_profile(self): self.assertEqual(analyze([dict(kind='security',action='allow',security_profile='none',log_end='yes')])[0]['check'],'MISSING_SECURITY_PROFILE')
    def test_logging(self): self.assertEqual(analyze([dict(kind='security',action='allow',security_profile='strict',log_end='no')])[0]['check'],'LOGGING_DISABLED')
    def test_clean(self): self.assertEqual(analyze([dict(kind='security',action='allow',security_profile='strict',log_end='yes')]),[])
    def test_nat(self): self.assertEqual(analyze([dict(kind='nat',source='any',destination='any',translation='dynamic')])[0]['check'],'BROAD_NAT_SCOPE')
    def test_scoped(self): self.assertEqual(analyze([dict(kind='nat',source='internal',destination='external',translation='dynamic')]),[])
    def test_unknown(self): self.assertEqual(analyze([dict(kind='other')])[0]['severity'],'info')
    def test_missing(self): self.assertEqual({x['check'] for x in analyze([dict(kind='nat')])},{'UNKNOWN_NAT_SCOPE','UNKNOWN_TRANSLATION'})
