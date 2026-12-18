import unittest

from . import local_tls, wire


class IsolatedTLS(unittest.TestCase):
    def test_authenticated_host_and_body_bounds(self):
        def serve(request):
            return wire.Response(request.url, 200, body=request.body)

        exchange = local_tls.HTTPS(["allowed.invalid"], serve)
        url = "https://allowed.invalid/object"
        req = wire.Request("POST", url, body=b"example")
        self.assertEqual(wire.send(exchange, req, timeout=2, max_bytes=7).body, b"example")
        with self.assertRaises(ValueError):
            wire.send(exchange, req, timeout=2, max_bytes=6)
        with self.assertRaises(OSError):
            wire.send(exchange, wire.Request("GET", "https://other.invalid/object"),
                      timeout=2, max_bytes=7)
        self.assertEqual(exchange.requests, 2)
