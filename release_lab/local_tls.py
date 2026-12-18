"""One-use HTTPS transactions over private socket pairs. Never bind or resolve."""

from datetime import datetime, timedelta, timezone
from http.client import HTTPSConnection
from http.server import BaseHTTPRequestHandler
from pathlib import Path
import socket
import ssl
from tempfile import TemporaryDirectory
from threading import Thread

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from . import channel, wire


def contexts(hosts):
    key = ed25519.Ed25519PrivateKey.generate()
    issuer = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Offline exercise")])
    now = datetime.now(timezone.utc)
    certificate = (x509.CertificateBuilder().subject_name(issuer).issuer_name(issuer)
                   .serial_number(x509.random_serial_number()).public_key(key.public_key())
                   .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(hours=1))
                   .add_extension(x509.SubjectAlternativeName([x509.DNSName(name) for name in hosts]), False)
                   .sign(key, None))
    pem = certificate.public_bytes(serialization.Encoding.PEM)
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.load_verify_locations(cadata=pem.decode("ascii"))
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    with TemporaryDirectory() as directory:
        bundle = Path(directory) / "synthetic.pem"
        bundle.write_bytes(pem + key.private_bytes(serialization.Encoding.PEM,
                           serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        server.load_cert_chain(bundle)
    return client, server


class HTTPS:
    """Inject local routing below the HTTP and TLS layers. Count application bytes."""

    def __init__(self, hosts, dispatch):
        self.client, self.server = contexts(hosts)
        self.dispatch = dispatch
        self.requests = self.bytes = 0

    def __call__(self, request, *, timeout, max_bytes):
        client, server = socket.socketpair()
        client.settimeout(timeout)
        server.settimeout(timeout)
        errors = []
        fixture = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                size = int(self.headers.get("Content-Length", 0))
                raw = self.rfile.read(size) if size else None
                url = "https://" + self.headers["Host"] + self.path
                fixture.requests += 1
                fixture.bytes += size
                reply = fixture.dispatch(wire.Request(self.command, url, tuple(self.headers.items()), raw))
                if reply is None:  # Server committed the write but did not send the reply.
                    return
                fixture.bytes += len(reply.body)
                self.send_response_only(reply.status)
                for header, value in reply.headers:
                    self.send_header(header, value)
                self.send_header("Content-Length", str(len(reply.body)))
                self.end_headers()
                self.wfile.write(reply.body)

            do_POST = do_GET

        def serve():
            try:
                with self.server.wrap_socket(server, server_side=True) as stream:
                    Handler(stream, ("offline", 0), None)
            except ssl.SSLError:
                # A certificate mismatch is surfaced at the verifying client.
                pass
            except Exception as exc:
                errors.append(exc)

        def connection(host, timeout):
            conn = HTTPSConnection(host, timeout=timeout, context=self.client)
            # No TCP options or resolver calls on a Unix socket pair.
            def connect():
                conn.sock = self.client.wrap_socket(client, server_hostname=host)
            conn.connect = connect
            return conn

        with client, server:
            thread = Thread(target=serve)
            thread.start()
            try:
                return channel.https(request, timeout=timeout, max_bytes=max_bytes, connection=connection)
            finally:
                client.close()
                thread.join(timeout)
                if thread.is_alive():
                    raise TimeoutError("fixture did not shut down")
                if errors:
                    raise errors[0]
