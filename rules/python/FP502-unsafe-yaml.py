import yaml


def bad_load(raw):
    # ruleid: FP502
    return yaml.load(raw)


def safe_load(raw):
    # ok: FP502
    return yaml.safe_load(raw)


def branch_must_sanitize(flag):
    uid = request.args.get("id")
    if flag:
        uid = int(uid)
    # Sanitized on only one branch -> must-sanitize preserves finding!
    # ruleid: FP089
    cursor.execute(f"SELECT * FROM users WHERE id = {uid}")
