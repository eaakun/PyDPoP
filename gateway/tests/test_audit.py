"""Hash-chained audit log: append, verify, tamper detection."""

from pydpop_gateway.audit import AuditLog


def test_append_and_verify(tmp_path):
    log = AuditLog(str(tmp_path / "audit.jsonl"))
    e1 = log.append({"endpoint": "mcp", "decision": "allowed", "method": "tools/list"})
    e2 = log.append({"endpoint": "mcp", "decision": "denied", "reason": "replay_detected"})
    assert e1["seq"] == 1
    assert e2["seq"] == 2
    assert e2["prev"] == e1["hash"]
    assert len(log) == 2
    ok, bad = log.verify_chain()
    assert ok is True and bad is None


def test_tamper_detected(tmp_path):
    path = str(tmp_path / "audit.jsonl")
    log = AuditLog(path)
    log.append({"endpoint": "mcp", "decision": "allowed"})
    log.append({"endpoint": "mcp", "decision": "allowed"})
    log.append({"endpoint": "mcp", "decision": "denied"})
    with open(path, encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    assert len(lines) == 3
    # Tamper with the middle entry's decision (hash no longer matches).
    tampered = lines[1].replace('"allowed"', '"denied"')
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(lines[0] + "\n" + tampered + "\n" + lines[2] + "\n")
    log2 = AuditLog(path)
    ok, bad = log2.verify_chain()
    assert ok is False and bad == 2


def test_empty_log_verifies(tmp_path):
    log = AuditLog(str(tmp_path / "audit.jsonl"))
    ok, bad = log.verify_chain()
    assert ok is True and bad is None
    assert len(log) == 0


def test_no_tokens_in_log(tmp_path):
    log = AuditLog(str(tmp_path / "audit.jsonl"))
    entry = log.append({"endpoint": "mcp", "decision": "allowed", "token_fp": "deadbeef"})
    with open(str(tmp_path / "audit.jsonl"), encoding="utf-8") as fh:
        assert "deadbeef" in fh.read()
    assert entry["token_fp"] == "deadbeef"
