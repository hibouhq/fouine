import hashlib
import os
import pickle
import subprocess
import tempfile
import requests
from xml.etree import ElementTree


def test_cases(user_input, data, url, xml_path, app):
    # ruleid: FP095
    eval(user_input)

    # ruleid: FP096
    exec(user_input)

    # ruleid: FP504
    pickle.loads(data)

    # ruleid: FP078s
    subprocess.run(user_input, shell=True)
    # ok: FP078s
    subprocess.run(["ls", "-la"], shell=False)

    # ruleid: FP295
    requests.get(url, verify=False)
    # ok: FP295
    requests.get(url, verify=True)

    # ruleid: FP328
    hashlib.md5(data)
    # ok: FP328
    hashlib.sha256(data)

    # ruleid: FP079
    Environment(loader=None, autoescape=False)

    # ruleid: FP377
    tempfile.mktemp()

    # ruleid: FP611
    ElementTree.parse(xml_path)

    # ruleid: FP489
    app.run(debug=True)
    # ok: FP489
    app.run(debug=False)

    # ruleid: FP276
    os.chmod("/tmp/x", 0o777)
    # ok: FP276
    os.chmod("/tmp/x", 0o600)
