import unittest
from validator import validate_event


class TestValidator(unittest.TestCase):
    def test_missing_event_type(self):
        ok, err = validate_event({})
        self.assertFalse(ok)
        self.assertIn("event_type", err)

    def test_browser_event_needs_url(self):
        ok, err = validate_event({"event_type": "url_visit"})
        self.assertFalse(ok)
        self.assertIn("requires a 'url'", err)

    def test_valid_event(self):
        ok, err = validate_event({"event_type": "url_visit", "url": "http://example.com"})
        self.assertTrue(ok)


if __name__ == "__main__":
    unittest.main()
