import hashlib
import os
import pickle
import subprocess
import tempfile
import requests
from xml.etree import ElementTree


def test_cases(user_input, data, url, xml_path, app):
    # ruleid: H-PY-010
    eval(user_input)

    # ruleid: H-PY-011
    exec(user_input)

    # ruleid: H-PY-012
    pickle.loads(data)

    # ruleid: H-PY-013
    subprocess.run(user_input, shell=True)
    # ok: H-PY-013
    subprocess.run(["ls", "-la"], shell=False)

    # ruleid: H-PY-014
    requests.get(url, verify=False)
    # ok: H-PY-014
    requests.get(url, verify=True)

    # ruleid: H-PY-015
    hashlib.md5(data)
    # ok: H-PY-015
    hashlib.sha256(data)

    # ruleid: H-PY-016
    Environment(loader=None, autoescape=False)

    # ruleid: H-PY-017
    tempfile.mktemp()

    # ruleid: H-PY-018
    ElementTree.parse(xml_path)

    # ruleid: H-PY-019
    app.run(debug=True)
    # ok: H-PY-019
    app.run(debug=False)

    # ruleid: H-PY-020
    os.chmod("/tmp/x", 0o777)
    # ok: H-PY-020
    os.chmod("/tmp/x", 0o600)
