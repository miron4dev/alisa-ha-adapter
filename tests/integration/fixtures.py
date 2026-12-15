"""Run once, offline. Only public roots and service-specific files leave tmpfs."""

import os
from pathlib import Path
import secrets
import subprocess


def openssl(*args):
    subprocess.run(["openssl", *args], check=True, stdout=subprocess.DEVNULL)


def issue(name, host):
    ca = f"/roots/{name}.pem"
    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-days", "1", "-subj", f"/CN={name} test root",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", "ca.key", "-out", ca)
    openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-subj", f"/CN={host}", "-out", "leaf.csr", "-keyout", "leaf.key")
    Path("extensions").write_text(
        f"subjectAltName=DNS:{host}\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n"
    )
    openssl("x509", "-req", "-in", "leaf.csr", "-CA", ca, "-CAkey", "ca.key",
            "-set_serial", "1", "-days", "1", "-extfile", "extensions", "-out", "leaf.pem")
    openssl("verify", "-x509_strict", "-CAfile", ca, "-verify_hostname", host, "leaf.pem")
    if name == "adapter":
        Path("/tls/privkey.pem").write_bytes(Path("leaf.key").read_bytes())
        Path("/tls/fullchain.pem").write_bytes(Path("leaf.pem").read_bytes() + Path(ca).read_bytes())
    else:
        Path(f"/tls/{name}-ca.pem").write_bytes(Path(ca).read_bytes())
        # WireMock's default keystore password. Access is restricted by the volume mount.
        openssl("pkcs12", "-export", "-inkey", "leaf.key", "-in", "leaf.pem",
                "-certfile", ca, "-out", f"/{name}/server.p12", "-passout", "pass:password")


os.umask(0o077)
os.chdir("/tmp")
issue("adapter", "adapter")
issue("ha", "ha.test")
issue("dialogs", "dialogs.yandex.net")
for credential in ("ha_token", "notify_token", "oauth_client_secret"):
    Path("/secrets", credential).write_text(secrets.token_hex(32))

Path("/config/adapter.yaml").write_text("""\
listen: ":8443"
tls:
  cert_file: /run/tls/fullchain.pem
  key_file: /run/tls/privkey.pem
state_dir: /var/lib/alisa-ha-adapter
installation_dir: /var/lib/alisa-ha-installation
home_assistant:
  url: https://ha.test
  ca_file: /run/tls/ha-ca.pem
  token_file: /run/secrets/ha_token
yandex:
  skill_id: synthetic
  notify_token_file: /run/secrets/notify_token
  oauth_client_id: integration
  oauth_client_secret_file: /run/secrets/oauth_client_secret
devices:
  - id: studio
    type: thermostat
    name: Heating
    room: Studio
    entity: climate.zone_7
    min: 17
    max: 23
""")

for name in ("config", "secrets", "tls", "roots", "state", "installation", "ha", "dialogs"):
    directory = Path("/", name)
    directory.chmod(0o700)
    for file in directory.iterdir():
        os.chown(file, 10001, 10001)
    os.chown(directory, 10001, 10001)
