from telemetry import writer
import config

event = {
    "event_id": "test-smoke-1",
    "event_type": "url_visit",
    "url": "http://example.com/path?token=abcd",
    "user_name": "alice",
    "password": "hunter2"
}
res = writer.write_event(event)
print("write_event:", res)
print("telemetry_path:", config.TELEMETRY_PATH)
try:
    with open(config.TELEMETRY_PATH, "r", encoding="utf-8") as f:
        data = f.read()
    print("file_raw:\n", data)
except Exception as e:
    print("failed to read telemetry file:", e)
