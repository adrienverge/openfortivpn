"""End-to-end tests of openfortivpn against a mock gateway.

Usage: sudo tests/gateway/test_openfortivpn.py <path to openfortivpn>

They need root privileges and pppd. The routes to 10.99.0.0/24 go through the
tunnel during the tests. Name servers are not changed.
"""

import hashlib
import os
import pathlib
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest

import mock_gateway as mock

TIMEOUT = 30
UP = "Tunnel is up and running."
EXE = "./openfortivpn"


class Client:
    """The program under test."""

    def __init__(self, port, *args, config=""):
        host = [f"localhost:{port}"] if port else []
        env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
        self.output = ""
        self.changed = threading.Condition()
        self.process = subprocess.Popen(
            [EXE, *host, "-v", "-c", config, "--set-dns=0", *args],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, env=env)
        self.reader = threading.Thread(target=self.read, daemon=True)
        self.reader.start()

    def read(self):
        """Collect the output."""
        for line in self.process.stdout:
            with self.changed:
                self.output += line.decode("utf-8", "replace")
                self.changed.notify_all()

    def wait_for(self, text):
        """Wait for a text in the output."""
        with self.changed:
            if not self.changed.wait_for(lambda: text in self.output, TIMEOUT):
                raise AssertionError(f"no {text!r} in output:\n{self.output}")

    def finish(self):
        """Wait for the end of the program and return its exit code."""
        try:
            code = self.process.wait(TIMEOUT)
        except subprocess.TimeoutExpired:
            raise AssertionError(f"still running:\n{self.output}") from None
        self.reader.join(TIMEOUT)
        return code

    def close(self):
        """Stop the program if a test failed."""
        if self.process.poll() is None:
            self.process.kill()
            self.process.wait()
        self.reader.join(TIMEOUT)
        self.process.stdout.close()


class TestOpenfortivpn(unittest.TestCase):
    """Each test has its own gateway, and its own client."""

    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.directory = pathlib.Path(directory.name)
        cls.certificate = mock.make_certificate(cls.directory, "openssl")
        der = ssl.PEM_cert_to_DER_cert(cls.certificate[0].read_text())
        cls.digest = hashlib.sha256(der).hexdigest()

    def gateway(self, **options):
        """Start a gateway."""
        gateway = mock.Gateway(self.certificate, **options)
        self.addCleanup(gateway.close)
        return gateway

    def client(self, gateway, *args, trust=True, **options):
        """Start openfortivpn."""
        if trust:
            args += (f"--trusted-cert={self.digest}",)
        client = Client(gateway and gateway.port, *args, **options)
        self.addCleanup(client.close)
        return client

    def check_tunnel(self, gateway, client):
        """Use the tunnel, then disconnect."""
        client.wait_for(UP)
        ping = subprocess.run(["ping", "-c", "3", "-i", "0.2", mock.SERVER_IP],
                              capture_output=True, timeout=TIMEOUT, check=False)
        self.assertEqual(ping.returncode, 0, (ping.stdout, client.output))
        self.assertEqual(gateway.peers[-1].pings, 3)
        client.process.send_signal(signal.SIGTERM)
        self.assertEqual(client.finish(), 0, client.output)
        self.assertTrue(gateway.logged_out.is_set())

    def test_password(self):
        """Authentication with a password."""
        gateway = self.gateway()
        self.check_tunnel(gateway, self.client(gateway, "-u", "me", "-p", "secret"))

    def test_wrong_password(self):
        """The gateway refuses the password."""
        gateway = self.gateway()
        client = self.client(gateway, "-u", "me", "-p", "wrong")
        self.assertEqual(client.finish(), 1)
        self.assertIn("Could not authenticate to gateway", client.output)
        self.assertEqual(gateway.peers, [])

    def test_configuration_file(self):
        """Options from a file, with special characters in the password."""
        password = "p\u00e2ss &=+% \u20ac"
        gateway = self.gateway(password=password, host_check=True)
        config = self.directory / "config"
        config.write_text(f"""# comment
host = localhost
port = {gateway.port}
username = me
password = {password}
hostcheck = abc
check-virtual-desktop = def
trusted-cert = {self.digest}
""", encoding="utf-8")
        client = self.client(None, trust=False, config=str(config))
        self.check_tunnel(gateway, client)
        self.assertIn("/remote/hostcheck_validate", gateway.requests)

    def test_token(self):
        """Two-factor authentication."""
        gateway = self.gateway(token="123456")
        client = self.client(gateway, "-u", "me", "-p", "secret", "--otp=123456")
        self.check_tunnel(gateway, client)

    def test_otp_form(self):
        """One-time password asked with an HTML form."""
        gateway = self.gateway(otp_form=True)
        client = self.client(gateway, "-u", "me", "-p", "secret", "--otp=123456")
        self.check_tunnel(gateway, client)

    def test_saml(self):
        """SAML login, with the session id sent by the browser."""
        with socket.create_server(("127.0.0.1", 0)) as sock:
            port = sock.getsockname()[1]
        gateway = self.gateway()
        client = self.client(gateway, f"--saml-login={port}")
        client.wait_for("Authenticate at")
        with socket.create_connection(("127.0.0.1", port), TIMEOUT) as browser:
            browser.sendall(b"GET /?id=123-abc HTTP/1.1\r\n\r\n")
            self.assertIn(b"200 OK", browser.recv(4096))
        self.check_tunnel(gateway, client)
        self.assertIn("/remote/saml/auth_id?id=123-abc", gateway.requests)

    def test_ca_file(self):
        """The certificate is verified with --ca-file."""
        gateway = self.gateway()
        client = self.client(gateway, "-u", "me", "-p", "secret",
                             f"--ca-file={self.certificate[0]}", trust=False)
        self.check_tunnel(gateway, client)

    def test_unknown_certificate(self):
        """Nothing is sent to a gateway with an unknown certificate."""
        gateway = self.gateway()
        client = self.client(gateway, "-u", "me", "-p", "secret", trust=False)
        self.assertEqual(client.finish(), 1)
        self.assertIn(f"--trusted-cert {self.digest}", client.output)
        self.assertEqual(gateway.requests, [])

    def test_connection_lost(self):
        """The gateway closes the connection while the tunnel is up."""
        gateway = self.gateway()
        client = self.client(gateway, "-u", "me", "-p", "secret")
        client.wait_for(UP)
        gateway.peers[0].conn.shutdown(socket.SHUT_RDWR)
        self.assertNotEqual(client.finish(), 0, client.output)


if __name__ == "__main__":
    if len(sys.argv) > 1 and not sys.argv[1].startswith("-"):
        EXE = str(pathlib.Path(sys.argv.pop(1)).resolve())
    unittest.main(verbosity=2)
