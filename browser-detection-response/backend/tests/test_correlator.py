import unittest
from correlator import correlate


class TestCorrelator(unittest.TestCase):
    def test_exec_and_process_escalation(self):
        events = [
            {"event_id": "e1", "device_name": "dev1", "is_executable_download": 1},
            {"event_id": "e2", "device_name": "dev1", "process_name": "bad.exe", "process_pid": 1234}
        ]
        incidents = correlate(events)
        # Expect at least one HIGH incident
        highs = [i for i in incidents if i.get("risk") == "HIGH"]
        self.assertTrue(len(highs) >= 1)

    def test_redirect_chain(self):
        events = [
            {"event_id": "r1", "device_name": "dev2", "feature_redirect_count": 5}
        ]
        incidents = correlate(events)
        meds = [i for i in incidents if i.get("risk") == "MEDIUM"]
        self.assertTrue(len(meds) >= 1)


if __name__ == "__main__":
    unittest.main()
