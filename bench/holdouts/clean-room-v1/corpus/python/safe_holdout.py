import secrets
import ssl
import jwt


def py_holdout_safe(token, key):
    ctx = ssl.create_default_context()
    num = secrets.randbelow(100)
    claims = jwt.decode(token, key, algorithms=["HS256"])
    return ctx, num, claims
