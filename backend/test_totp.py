import unittest

from backend import totp


class TotpTests(unittest.TestCase):
    def test_roundtrip_and_window(self):
        secret = totp.generate_secret()
        code = totp.totp(secret)
        self.assertTrue(totp.verify_totp(secret, code))
        self.assertFalse(totp.verify_totp(secret, "000000"))
        self.assertFalse(totp.verify_totp(secret, "abcdef"))

    def test_otpauth_uri(self):
        uri = totp.otpauth_uri("JBSWY3DPEHPK3PXP", account="admin", issuer="xedr")
        self.assertIn("otpauth://totp/", uri)
        self.assertIn("secret=JBSWY3DPEHPK3PXP", uri)
        self.assertIn("issuer=xedr", uri)


if __name__ == "__main__":
    unittest.main()
