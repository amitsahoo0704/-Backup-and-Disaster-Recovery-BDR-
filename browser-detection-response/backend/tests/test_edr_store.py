import os
import tempfile
import unittest

import config
import edr_store


class TestEdrStore(unittest.TestCase):
    def test_save_and_load(self):
        td = tempfile.mkdtemp()
        path = os.path.join(td, "edr_commands.json")
        config.EDR_COMMANDS_PATH = path

        commands = {
            "c1": {"command_id": "c1", "status": "PENDING"}
        }
        ok = edr_store.save_commands(commands)
        self.assertTrue(ok)
        loaded = edr_store.load_commands()
        self.assertEqual(loaded.get("c1", {}).get("status"), "PENDING")


if __name__ == "__main__":
    unittest.main()
