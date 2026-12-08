def bad_sql():
    uid = request.args.get("id")
    # ruleid: FP089
    cursor.execute(f"SELECT * FROM users WHERE id = {uid}")


def safe_sql():
    uid = int(request.args.get("id"))
    # ok: FP089
    cursor.execute(f"SELECT * FROM users WHERE id = {uid}")
