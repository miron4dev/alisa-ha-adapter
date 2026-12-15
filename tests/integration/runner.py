"""HTTPS client executed inside the isolated project, with no Docker access."""

import base64
import errno
import http.client
import json
import os
import socket
import ssl
import sys
import time

HOSTS = {"ha": "ha.test", "dialogs": "dialogs.yandex.net", "adapter": "adapter:8443"}
MOCKS = ("ha", "dialogs")
REDIRECT = "https://social.yandex.net/broker/redirect"


def request(service, method, path, *, headers=None, body=None, trust=None):
    # Fixed destinations only. http.client returns redirects without following them.
    context = ssl.create_default_context(cafile=f"/roots/{trust or service}.pem")
    client = http.client.HTTPSConnection(HOSTS[service], context=context, timeout=3)
    try:
        client.request(method, path, body=body, headers=headers or {})
        response = client.getresponse()
        return response.status, response.headers, response.read()
    finally:
        client.close()


def admin(service, path, method="GET", data=None):
    auth = base64.b64encode(("runner:" + os.environ["MOCK_PASSWORD"]).encode()).decode()
    status, _, body = request(
        service, method, "/__admin/" + path,
        headers={"Authorization": "Basic " + auth, "Content-Type": "application/json"},
        body=json.dumps(data) if data is not None else None,
    )
    if status not in (200, 201, 204):
        raise AssertionError("admin request failed")
    return json.loads(body) if body.strip() else None


def empty_journals():
    for service in MOCKS:
        if admin(service, "requests")["requests"] != []:
            raise AssertionError("unexpected request")


def prepare():
    # A UDP connect only asks the kernel to select a route. Send no packets.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        if probe.connect_ex(("192.0.2.1", 443)) != errno.ENETUNREACH:
            raise AssertionError("external route")
    deadline = time.monotonic() + 40
    for service in MOCKS:
        while True:
            try:
                admin(service, "mappings")
                break
            except ssl.SSLError:
                raise
            except OSError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.25)

        other = "ha" if service == "dialogs" else "dialogs"
        try:
            request(service, "GET", "/__admin/mappings", trust=other)
        except ssl.SSLCertVerificationError:
            pass
        else:
            raise AssertionError("wrong CA accepted")

        if request(service, "GET", "/__admin/requests")[0] != 401:
            raise AssertionError("public journal")
        admin(service, "reset", "POST")
    empty_journals()


def check_mocks():
    for service in MOCKS:
        admin(service, "mappings", "POST", {
            "request": {"method": "GET", "url": "/probe"},
            "response": {"status": 303, "headers": {"Location": REDIRECT}},
        })
        status, headers, _ = request(service, "GET", "/probe")
        if status != 303 or headers["Location"] != REDIRECT:
            raise AssertionError("redirect not captured")
        events = admin(service, "requests")["requests"]
        if len(events) != 1 or not events[0]["wasMatched"] or events[0]["request"]["url"] != "/probe":
            raise AssertionError("journal mismatch")
        admin(service, "reset", "POST")
        if admin(service, "mappings")["mappings"]:
            raise AssertionError("stubs not cleared")
    empty_journals()


try:
    {"prepare": prepare, "probe": check_mocks, "verify": empty_journals}[sys.argv[1]]()
except ssl.SSLCertVerificationError:
    sys.exit(10)
except ssl.SSLError:
    sys.exit(11)
except socket.gaierror:
    sys.exit(12)
except ConnectionRefusedError:
    sys.exit(13)
except TimeoutError:
    sys.exit(14)
except AssertionError:
    sys.exit(15)
