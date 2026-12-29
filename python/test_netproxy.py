import asyncio
import os
from pathlib import Path
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import unittest

import netproxy

ROOT = Path(__file__).resolve().parent.parent


class ProtocolTests(unittest.IsolatedAsyncioTestCase):
    async def test_wire_request_and_authentication(self):
        request = netproxy.encode_request("密码".encode(), b"example.com", 443)
        self.assertEqual(request, b"NPX1\x00\x06" + "密码".encode() + b"\x00\x0bexample.com\x01\xbb")
        reader = asyncio.StreamReader()
        reader.feed_data(request)
        self.assertEqual(await netproxy.read_request(reader, "密码".encode()), ("example.com", 443))
        reader = asyncio.StreamReader()
        reader.feed_data(request)
        with self.assertRaisesRegex(netproxy.ProtocolError, "authentication"):
            await netproxy.read_request(reader, b"incorrect")

    def test_password_and_addresses(self):
        for value in ("", "a\nb", "a\rb", "a\0b", "密" * 342):
            with self.subTest(value=value), self.assertRaises(ValueError):
                netproxy.password_bytes(value)
        self.assertEqual(netproxy.split_address("[::1]:8443"), ("::1", 8443))
        for value in ("::1:8443", "host:", "host:65536"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                netproxy.split_address(value)

    async def test_invalid_socks_command_and_address(self):
        for request, reply in ((b"\x05\x02\x00\x01", 7), (b"\x05\x01\x00\x09", 8)):
            sent = bytearray()

            class Writer:
                def write(self, data):
                    sent.extend(data)

                async def drain(self):
                    pass

            reader = asyncio.StreamReader()
            reader.feed_data(b"\x05\x01\x00" + request)
            with self.subTest(request=request), self.assertRaises(netproxy.ProtocolError):
                await netproxy.read_socks_request(reader, Writer())
            self.assertEqual(sent, b"\x05\x00" + bytes((5, reply, 0, 1, 0, 0, 0, 0, 0, 0)))

    async def test_socks_ipv6_address_and_unsupported_authentication(self):
        class Writer:
            def __init__(self):
                self.sent = bytearray()

            def write(self, data):
                self.sent.extend(data)

            async def drain(self):
                pass

        writer = Writer()
        reader = asyncio.StreamReader()
        reader.feed_data(b"\x05\x01\x00\x05\x01\x00\x04" + socket.inet_pton(socket.AF_INET6, "::1") + b"\x01\xbb")
        self.assertEqual(await netproxy.read_socks_request(reader, writer), (b"::1", 443))
        self.assertEqual(writer.sent, b"\x05\x00")

        writer = Writer()
        reader = asyncio.StreamReader()
        reader.feed_data(b"\x05\x01\x02")
        with self.assertRaises(netproxy.ProtocolError):
            await netproxy.read_socks_request(reader, writer)
        self.assertEqual(writer.sent, b"\x05\xff")


@unittest.skipUnless(shutil.which("openssl"), "openssl is required for integration tests")
class IntegrationTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.tempdir = tempfile.TemporaryDirectory()
        cls.cert = Path(cls.tempdir.name) / "server.crt"
        cls.key = Path(cls.tempdir.name) / "server.key"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
             "-keyout", str(cls.key), "-out", str(cls.cert), "-subj", "/CN=localhost",
             "-addext", "subjectAltName=DNS:localhost"],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        cls.go_binary = Path(cls.tempdir.name) / "netproxy"
        if shutil.which("go"):
            subprocess.run(["go", "build", "-o", str(cls.go_binary), "./cmd/netproxy"],
                           cwd=ROOT, check=True)

    @classmethod
    def tearDownClass(cls):
        cls.tempdir.cleanup()

    async def asyncSetUp(self):
        async def echo(reader, writer):
            try:
                while data := await reader.read(65536):
                    writer.write(data)
                    await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()

        self.echo = await asyncio.start_server(echo, "127.0.0.1", 0)
        self.echo_port = self.echo.sockets[0].getsockname()[1]
        self.processes = []

    async def asyncTearDown(self):
        for process in reversed(self.processes):
            if process.returncode is None:
                process.terminate()
                try:
                    await asyncio.wait_for(process.wait(), 5)
                except asyncio.TimeoutError:
                    process.kill()
                    await process.wait()
        self.echo.close()
        await self.echo.wait_closed()

    async def start_proxy(self, implementation, mode, arguments, password="correct"):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        command = ([str(self.go_binary)] if implementation == "go"
                   else [shutil.which("python3"), str(ROOT / "python/netproxy.py")])
        env = dict(os.environ, NETPROXY_PASSWORD=password)
        process = await asyncio.create_subprocess_exec(
            *command, mode, "--listen", f"127.0.0.1:{port}", *arguments,
            cwd=ROOT, env=env, stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        self.processes.append(process)
        for _ in range(100):
            if process.returncode is not None:
                self.fail(f"{implementation} {mode} exited with {process.returncode}")
            try:
                _, writer = await asyncio.open_connection("127.0.0.1", port)
                writer.close()
                await writer.wait_closed()
                return port
            except OSError:
                await asyncio.sleep(0.05)
        self.fail(f"{implementation} {mode} did not start")

    async def exchange(self, client_port, expected_status=0, kind=1):
        reader, writer = await asyncio.open_connection("127.0.0.1", client_port)
        try:
            writer.write(b"\x05\x01\x00")
            await writer.drain()
            self.assertEqual(await asyncio.wait_for(reader.readexactly(2), 5), b"\x05\x00")
            address = b"\x01\x7f\x00\x00\x01" if kind == 1 else b"\x03\x09localhost"
            writer.write(b"\x05\x01\x00" + address + struct.pack("!H", self.echo_port))
            await writer.drain()
            reply = await asyncio.wait_for(reader.readexactly(10), 5)
            self.assertEqual(reply[1], expected_status)
            if expected_status == 0:
                message = b"tunnel-check" * 10000
                writer.write(message)
                await writer.drain()
                self.assertEqual(await asyncio.wait_for(reader.readexactly(len(message)), 5), message)
        finally:
            writer.close()
            await writer.wait_closed()

    async def tunnel(self, server_impl, client_impl, password="correct", server_name="localhost"):
        server = await self.start_proxy(server_impl, "server",
                                        ["--cert", str(self.cert), "--key", str(self.key)])
        return await self.start_proxy(client_impl, "client",
                                      ["--server", f"127.0.0.1:{server}", "--ca", str(self.cert),
                                       "--server-name", server_name], password)

    async def test_python_tunnel_and_rejected_authentication(self):
        client = await self.tunnel("python", "python")
        await self.exchange(client)
        await self.exchange(client, kind=3)
        wrong = await self.tunnel("python", "python", password="wrong")
        await self.exchange(wrong, expected_status=5)

    async def test_rejects_wrong_certificate_name(self):
        client = await self.tunnel("python", "python", server_name="wrong.example")
        await self.exchange(client, expected_status=1)

    @unittest.skipUnless(shutil.which("go"), "Go is required for interoperability tests")
    async def test_go_interoperability(self):
        for server, client in (("go", "python"), ("python", "go")):
            with self.subTest(server=server, client=client):
                port = await self.tunnel(server, client)
                await self.exchange(port)


if __name__ == "__main__":
    unittest.main()
