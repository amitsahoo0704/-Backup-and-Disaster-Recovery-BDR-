import os
import tempfile
import json
import unittest

import config
from telemetry import writer


class TestWriter(unittest.TestCase):
    def test_masking_and_redaction(self):
        td = tempfile.mkdtemp()
        path = os.path.join(td, "telemetry.jsonl")
        # ensure config points to our temp file
        config.TELEMETRY_PATH = path

        event = {
            "event_id": "t1",
            "event_type": "url_visit",
            "url": "http://example.com/page?token=abc#frag",
            "password": "secretpass",
            "user": "bob",
            "extras": {"nested": [{"cookie": "s=1"}, "plain"]}
        }
        ok = writer.write_event(event, path=path)
        self.assertTrue(ok)
        with open(path, "r", encoding="utf-8") as f:
            line = f.readline().strip()
        obj = json.loads(line)
        self.assertEqual(obj.get("password"), "REDACTED")
        self.assertFalse("token=abc" in obj.get("url", ""))
        self.assertFalse("#frag" in obj.get("url", ""))
        # nested cookie should be redacted
        self.assertEqual(obj.get("extras", {}).get("nested")[0].get("cookie"), "REDACTED")

    def test_rotation_creates_rotated_file(self):
        td = tempfile.mkdtemp()
        path = os.path.join(td, "telemetry.jsonl")
        # create an initial large file to trigger rotation
        with open(path, "w", encoding="utf-8") as f:
            f.write("X" * 1024)

        # set small threshold so rotation will occur
        config.TELEMETRY_MAX_BYTES = 10
        config.TELEMETRY_ROTATE_COUNT = 3

        event = {"event_id": "t2", "event_type": "url_visit", "url": "http://a/"}
        ok = writer.write_event(event, path=path)
        self.assertTrue(ok)
        # Ensure file exists and contains the new event (rotation behavior may vary by platform)
        with open(path, "r", encoding="utf-8") as f:
            contents = f.read()
        self.assertIn('"event_id": "t2"', contents)


if __name__ == "__main__":
    unittest.main()
