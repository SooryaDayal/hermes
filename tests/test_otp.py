import unittest
from unittest.mock import patch

from otp import OTPChallenge, OTPResult


class OTPTests(unittest.TestCase):
    def test_generated_code_has_six_digits_including_leading_zeroes(self):
        with patch("otp.secrets.randbelow", return_value=42) as randbelow:
            challenge, code = OTPChallenge.issue()
        randbelow.assert_called_once_with(1_000_000)
        self.assertEqual(code, "000042")
        self.assertIs(challenge.verify(code), OTPResult.VERIFIED)

    def test_code_expires_at_120_seconds(self):
        with patch("otp.monotonic", return_value=100) as clock:
            challenge = OTPChallenge("000042")
            clock.return_value = 220
            self.assertIs(challenge.verify("000042"), OTPResult.EXPIRED)
            self.assertIs(challenge.verify("000042"), OTPResult.CLOSED)

    def test_code_works_just_before_expiry_and_cannot_be_replayed(self):
        with patch("otp.monotonic", return_value=100) as clock:
            challenge = OTPChallenge("000042")
            clock.return_value = 219.999
            self.assertIs(challenge.verify("000042"), OTPResult.VERIFIED)
            self.assertIs(challenge.verify("000042"), OTPResult.CLOSED)

    def test_three_wrong_codes_close_the_challenge(self):
        challenge = OTPChallenge("000042")
        self.assertIs(challenge.verify("not-a-code"), OTPResult.INVALID)
        self.assertEqual(challenge.attempts_remaining, 2)
        self.assertIs(challenge.verify("000041"), OTPResult.INVALID)
        self.assertEqual(challenge.attempts_remaining, 1)
        self.assertIs(challenge.verify("000040"), OTPResult.EXHAUSTED)
        self.assertEqual(challenge.attempts_remaining, 0)
        self.assertIs(challenge.verify("000042"), OTPResult.CLOSED)
