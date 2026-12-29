#!/usr/bin/env python3
"""SOCKS5 client and TLS proxy server compatible with the Go implementation."""

import argparse
import asyncio
import hmac
import ipaddress
import logging
import os
import socket
import ssl
import struct
import sys

MAGIC = b"NPX1"
MAX_PASSWORD = 1024
MAX_HOST = 255
HANDSHAKE_TIMEOUT = 15
CONNECT_TIMEOUT = 10
LOG = logging.getLogger("netproxy")


class ProtocolError(Exception):
    pass


def password_bytes(password):
    value = password.encode("utf-8")
    if not 1 <= len(value) <= MAX_PASSWORD or any(c in value for c in (0, 10, 13)):
        raise ValueError("password must be 1-1024 bytes and contain no NUL or line breaks")
    return value


def split_address(address):
    if address.startswith("["):
        end = address.find("]")
        if end < 0 or address[end + 1 : end + 2] != ":":
            raise ValueError("address must be host:port or [IPv6]:port")
        host, port = address[1:end], address[end + 2 :]
    else:
        if address.count(":") != 1:
            raise ValueError("address must be host:port or [IPv6]:port")
        host, port = address.rsplit(":", 1)
    if not port.isascii() or not port.isdecimal() or not 0 <= int(port) <= 65535:
        raise ValueError("invalid TCP port")
    return host, int(port)


async def read_u16(reader):
    return struct.unpack("!H", await reader.readexactly(2))[0]


def encode_request(password, host, port):
    if not 1 <= len(host) <= MAX_HOST or not 1 <= port <= 65535:
        raise ProtocolError("invalid destination")
    return MAGIC + struct.pack("!H", len(password)) + password + struct.pack("!H", len(host)) + host + struct.pack("!H", port)


async def read_request(reader, password):
    if await reader.readexactly(4) != MAGIC:
        raise ProtocolError("unsupported protocol")
    size = await read_u16(reader)
    if not 1 <= size <= MAX_PASSWORD:
        raise ProtocolError("invalid password length")
    if not hmac.compare_digest(await reader.readexactly(size), password):
        raise ProtocolError("authentication failed")
    size = await read_u16(reader)
    if not 1 <= size <= MAX_HOST:
        raise ProtocolError("invalid destination host length")
    host = await reader.readexactly(size)
    port = await read_u16(reader)
    if port == 0:
        raise ProtocolError("invalid destination port")
    try:
        return host.decode("utf-8"), port
    except UnicodeDecodeError as exc:
        raise ProtocolError("invalid destination hostname") from exc


async def socks_reply(writer, status):
    writer.write(bytes((5, status, 0, 1, 0, 0, 0, 0, 0, 0)))
    await writer.drain()


async def read_socks_request(reader, writer):
    version, count = await reader.readexactly(2)
    if version != 5 or count == 0:
        raise ProtocolError("invalid SOCKS5 greeting")
    methods = await reader.readexactly(count)
    if 0 not in methods:
        writer.write(b"\x05\xff")
        await writer.drain()
        raise ProtocolError("SOCKS5 no-auth method required")
    writer.write(b"\x05\x00")
    await writer.drain()
    version, command, reserved, kind = await reader.readexactly(4)
    if version != 5 or reserved != 0:
        await socks_reply(writer, 1)
        raise ProtocolError("invalid SOCKS5 request")
    if command != 1:
        await socks_reply(writer, 7)
        raise ProtocolError("only SOCKS5 CONNECT is supported")
    if kind == 1:
        host = str(ipaddress.IPv4Address(await reader.readexactly(4))).encode()
    elif kind == 4:
        host = str(ipaddress.IPv6Address(await reader.readexactly(16))).encode()
    elif kind == 3:
        size = (await reader.readexactly(1))[0]
        if not size:
            raise ProtocolError("empty SOCKS5 destination")
        host = await reader.readexactly(size)
    else:
        await socks_reply(writer, 8)
        raise ProtocolError("unsupported SOCKS5 address type")
    port = await read_u16(reader)
    if port == 0:
        await socks_reply(writer, 1)
        raise ProtocolError("invalid destination port")
    return host, port


async def close_writer(writer):
    writer.close()
    try:
        await writer.wait_closed()
    except (OSError, ssl.SSLError):
        pass


async def relay(reader_a, writer_a, reader_b, writer_b):
    async def copy(reader, writer):
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
        if writer.can_write_eof():
            writer.write_eof()
            await writer.drain()
        else:
            # asyncio TLS streams cannot send a write-side EOF independently.
            writer.close()

    tasks = [asyncio.create_task(copy(reader_a, writer_b)),
             asyncio.create_task(copy(reader_b, writer_a))]
    try:
        await asyncio.gather(*tasks)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def handle_server(reader, writer, password):
    destination = None
    try:
        host, port = await asyncio.wait_for(read_request(reader, password), HANDSHAKE_TIMEOUT)
        try:
            dst_reader, destination = await asyncio.wait_for(
                asyncio.open_connection(host, port), CONNECT_TIMEOUT
            )
        except (OSError, ValueError, asyncio.TimeoutError) as exc:
            writer.write(b"\x01")
            await writer.drain()
            LOG.info("could not connect to destination: %s", exc)
            return
        writer.write(b"\x00")
        await writer.drain()
        LOG.info("connected to %s:%s", host, port)
        await relay(reader, writer, dst_reader, destination)
    except (ProtocolError, asyncio.IncompleteReadError, asyncio.TimeoutError) as exc:
        LOG.info("rejected client: %s", exc)
    except (OSError, ssl.SSLError) as exc:
        LOG.info("server connection ended: %s", exc)
    finally:
        if destination is not None:
            await close_writer(destination)
        await close_writer(writer)


async def handle_client(reader, writer, password, server, context, server_name):
    remote = None
    try:
        host, port = await asyncio.wait_for(read_socks_request(reader, writer), HANDSHAKE_TIMEOUT)
        try:
            remote_reader, remote = await asyncio.wait_for(
                asyncio.open_connection(*server, ssl=context, server_hostname=server_name),
                CONNECT_TIMEOUT,
            )
        except (OSError, ssl.SSLError, asyncio.TimeoutError) as exc:
            LOG.info("could not connect to proxy server: %s", exc)
            await socks_reply(writer, 1)
            return
        try:
            remote.write(encode_request(password, host, port))
            await asyncio.wait_for(remote.drain(), HANDSHAKE_TIMEOUT)
            status = await asyncio.wait_for(remote_reader.readexactly(1), HANDSHAKE_TIMEOUT)
        except (OSError, ssl.SSLError, asyncio.IncompleteReadError, asyncio.TimeoutError, ProtocolError) as exc:
            LOG.info("proxy request failed: %s", exc)
            await socks_reply(writer, 5)
            return
        if status != b"\x00":
            await socks_reply(writer, 5)
            return
        await socks_reply(writer, 0)
        await relay(reader, writer, remote_reader, remote)
    except (ProtocolError, asyncio.IncompleteReadError, asyncio.TimeoutError) as exc:
        LOG.info("rejected SOCKS client: %s", exc)
    except (OSError, ssl.SSLError) as exc:
        LOG.info("client connection ended: %s", exc)
    finally:
        if remote is not None:
            await close_writer(remote)
        await close_writer(writer)


def make_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="mode", required=True)
    server = subparsers.add_parser("server")
    server.add_argument("--listen", default=":8443")
    server.add_argument("--cert", required=True)
    server.add_argument("--key", required=True)
    client = subparsers.add_parser("client")
    client.add_argument("--listen", default="127.0.0.1:1080")
    client.add_argument("--server", required=True)
    client.add_argument("--server-name", default="")
    client.add_argument("--ca", required=True)
    return parser


async def run(args):
    password = password_bytes(os.environ.get("NETPROXY_PASSWORD", ""))
    host, port = split_address(args.listen)
    if args.mode == "server":
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_cert_chain(args.cert, args.key)
        handler = lambda reader, writer: handle_server(reader, writer, password)
        listener = await asyncio.start_server(handler, host or None, port, ssl=context,
                                              ssl_handshake_timeout=HANDSHAKE_TIMEOUT)
    else:
        server = split_address(args.server)
        if not server[0] or server[1] == 0:
            raise ValueError("invalid server address")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_verify_locations(cafile=args.ca)
        name = args.server_name or server[0]
        handler = lambda reader, writer: handle_client(reader, writer, password, server, context, name)
        listener = await asyncio.start_server(handler, host or None, port)
    addresses = ", ".join(str(sock.getsockname()) for sock in listener.sockets)
    LOG.info("%s listening on %s", args.mode, addresses)
    async with listener:
        await listener.serve_forever()


def main():
    logging.basicConfig(level=logging.INFO, format="netproxy: %(asctime)s %(message)s")
    args = make_parser().parse_args()
    try:
        asyncio.run(run(args))
    except KeyboardInterrupt:
        pass
    except (ValueError, OSError, ssl.SSLError, socket.gaierror) as exc:
        LOG.error("%s", exc)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
