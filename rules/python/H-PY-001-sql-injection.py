def bad_sql():
    uid = request.args.get("id")
    # ruleid: H-PY-001
    cursor.execute(f"SELECT * FROM users WHERE id = {uid}")


def safe_sql():
    uid = int(request.args.get("id"))
    # ok: H-PY-001
    cursor.execute(f"SELECT * FROM users WHERE id = {uid}")
