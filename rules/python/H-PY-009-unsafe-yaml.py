import yaml


def bad_load(raw):
    # ruleid: H-PY-009
    return yaml.load(raw)


def safe_load(raw):
    # ok: H-PY-009
    return yaml.safe_load(raw)


def branch_must_sanitize(flag):
    uid = request.args.get("id")
    if flag:
        uid = int(uid)
    # Sanitized on only one branch -> must-sanitize preserves finding!
    # ruleid: H-PY-001
    cursor.execute(f"SELECT * FROM users WHERE id = {uid}")
