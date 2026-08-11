---
name: Bug report
about: Report a conversion problem or crash
labels: bug
---

**Describe the bug**
A clear description of what went wrong.

**To reproduce**
The command or API call used, and a sample input line (redact anything
sensitive — IPs, hostnames, and usernames can be replaced with examples):

```bash
jsoncef --input sample.ndjson
```

```json
{"paste": "a minimal JSON event or log line that triggers the problem"}
```

**Expected output**
The CEF line (or behavior) you expected.

**Actual output**
What jsoncef produced instead, including any traceback.

**Environment**
- jsoncef version (`pip show jsoncef`):
- Python version:
- OS:
