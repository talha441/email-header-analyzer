import unittest,sys,os
sys.path.insert(0,os.path.dirname(os.path.dirname(__file__)))
from emailheaders import analyze
class T(unittest.TestCase):
 def test_fail(self):self.assertGreaterEqual(analyze('From: a@bank.com\nReturn-Path: <x@evil.com>\nAuthentication-Results: spf=fail dkim=fail dmarc=fail')['risk_score'],60)
 def test_pass(self):self.assertLess(analyze('From: a@bank.com\nReturn-Path: <a@bank.com>\nAuthentication-Results: spf=pass dkim=pass dmarc=pass')['risk_score'],30)
if __name__=='__main__':unittest.main()
