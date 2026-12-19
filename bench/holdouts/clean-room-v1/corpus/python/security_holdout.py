import random
import ssl
import jwt


def py_holdout_bad(token):
    ctx = ssl._create_unverified_context()
    num = random.randint(1, 100)
    claims = jwt.decode(token, options={"verify_signature": False})
    return ctx, num, claims
