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

    # ruleid: H-PY-021
    ssl._create_unverified_context()
    # ok: H-PY-021
    ssl.create_default_context()

    # ruleid: H-PY-022
    random.randint(1, 100)
    # ok: H-PY-022
    secrets.randbelow(100)

    # ruleid: H-PY-023
    jwt.decode(data, verify=False)
    # ruleid: H-PY-023
    jwt.decode(data, options={"verify_signature": False})
    # ok: H-PY-023
    jwt.decode(data, key="k", algorithms=["HS256"])

    # ruleid: H-PY-024
    mark_safe(user_input)
    # ruleid: H-PY-024
    safestring.mark_safe(user_input)
    # ok: H-PY-024
    mark_safe("<strong>static</strong>")
    # ok: H-PY-024
    safestring.mark_safe("<span>ok</span>")

    # ruleid: H-PY-025
    app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)
    # ruleid: H-PY-025
    app.add_middleware(CORSMiddleware, allow_credentials=True, allow_origins=["*"])
    # ok: H-PY-025
    app.add_middleware(CORSMiddleware, allow_origins=["https://app.example.invalid"], allow_credentials=True)

    # ruleid: H-PY-026
    csrf_exempt(handle_post)

    # ruleid: H-PY-027
    tar.extractall("/tmp/out")
    # ok: H-PY-027
    tar.extractall("/tmp/out", filter="data")
    # ok: H-PY-027
    tar.extractall("/tmp/out", filter='data')

    # ruleid: H-PY-028
    jwt.encode({"sub": "a"}, "", algorithm="none")
    # ruleid: H-PY-028
    jwt.get_unverified_claims(data)
    # ok: H-PY-028
    jwt.encode({"sub": "a"}, "k", algorithm="HS256")

    # ruleid: H-PY-029
    etree.XMLParser(resolve_entities=True)
    # ok: H-PY-029
    etree.XMLParser(resolve_entities=False)

    zf = zipfile.ZipFile("bundle.zip")
    # ruleid: H-PY-030
    zf.extractall("/tmp/out")
