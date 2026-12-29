"""Loopback-only Chromium proxy. Pin every upstream connection to verified public IPs.

CDP Fetch guards page requests but not WebSocket handshakes. Chromium sends HTTP,
HTTPS and WebSockets through this mandatory proxy, including worker connections.
No TLS interception, cookies, request bodies or destination URLs are logged.
"""
from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import re
import socket
import struct
from typing import Callable
from urllib.parse import urlsplit


_LOCAL_SUFFIXES = ('.localhost', '.local', '.internal', '.lan', '.home.arpa', '.intranet', '.corp')


def tunnel_host_ok(host, blocked_ip) -> bool:
    """A destination a View-from tunnel may carry, judged without resolving it: a public IP
    literal, or a dotted name that is not a local or private-network one."""
    host = (host or '').strip().lower().rstrip('.')
    try:
        ipaddress.ip_address(host.strip('[]'))
    except ValueError:
        return ('.' in host and host != 'localhost' and not host.endswith(_LOCAL_SUFFIXES)
                and bool(re.fullmatch(r'[a-z0-9.-]{1,253}', host)) and not re.fullmatch(r'[0-9.]+', host))
    return not blocked_ip(host.strip('[]'))


class PublicNetworkProxy:
    def __init__(self, blocked_ip):
        self.blocked_ip = blocked_ip
        # "View from" (ct_browser_location): answers the SOCKS port every connection must leave
        # through, or raises; None sends connections straight out. Never falls back to direct.
        self.via: Callable[[], int] | None = None
        self.server = None
        self.tasks = set()

    async def start(self) -> int:
        self.server = await asyncio.start_server(self._accept, '127.0.0.1', 0, limit=16384)
        return self.server.sockets[0].getsockname()[1]

    def _accept(self, reader, writer):
        if len(self.tasks) >= 256:
            writer.close()
            return
        task = asyncio.create_task(self._serve(reader, writer))
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    async def close(self):
        server, self.server = self.server, None
        if server is not None:
            server.close()
        pending = list(self.tasks)
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
        if server is not None:
            await server.wait_closed()

    async def _addresses(self, host, port):
        infos = await asyncio.wait_for(asyncio.get_running_loop().getaddrinfo(
            host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP), 5)
        addresses = list(dict.fromkeys(info[4][0] for info in infos))
        # Reject mixed public/private DNS answers, not just the first answer.
        if not addresses or any(self.blocked_ip(ip) for ip in addresses):
            raise PermissionError('Public addresses only')
        return addresses

    async def _connect(self, host, port):
        via = self.via
        if via is not None:
            # Through a View-from tunnel the name is never looked up here: home DNS would learn
            # every site, and the site's DNS would answer for home. The tunnel resolves it at the
            # far end, where nothing private is reachable; names and literals are checked by form.
            if not tunnel_host_ok(host, self.blocked_ip):
                raise PermissionError('Public addresses only')
            return await socks_connect(via(), host, port)
        addresses = await self._addresses(host, port)
        # Use the checked literal, never resolve the hostname a second time.
        async with asyncio.timeout(10):
            for ip in addresses:
                try:
                    return await asyncio.open_connection(ip, port)
                except OSError:
                    continue
        raise OSError('Upstream unavailable')

    @staticmethod
    def _destination(method, target):
        parsed = urlsplit('//' + target if method == 'CONNECT' else target)
        if (method != 'CONNECT' and parsed.scheme not in {'http', 'ws'}) or not parsed.hostname:
            raise ValueError('Unsupported proxy request')
        if parsed.username is not None or parsed.password is not None or parsed.fragment:
            raise ValueError('Invalid authority')
        if method == 'CONNECT' and (parsed.path or parsed.query):
            raise ValueError('Invalid CONNECT authority')
        host = parsed.hostname
        port = parsed.port if parsed.port is not None else (443 if method == 'CONNECT' else 80)
        if '%' in host or not 1 <= port <= 65535:
            raise ValueError('Invalid destination')
        path = (parsed.path or '/') + ('?' + parsed.query if parsed.query else '')
        return host, port, path

    async def _serve(self, reader, writer):
        upstream = None
        connected = False
        denied = b'403 Forbidden'
        try:
            try:
                head = await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'), 10)
            except (TimeoutError, asyncio.IncompleteReadError):
                # Chrome opens connections ahead of need. An answer to no request would be read as the
                # answer to the next one, so such a connection is only closed.
                connected = True
                raise
            first, headers = head.split(b'\r\n', 1)
            method, target, version = first.decode('ascii').split(' ')
            if not re.fullmatch('[A-Z]{1,16}', method) or version != 'HTTP/1.1':
                raise ValueError('Invalid request')
            host, port, path = self._destination(method, target)
            try:
                remote, upstream = await self._connect(host, port)
            except PermissionError:
                raise
            except OSError:  # Allowed, but nothing answered there.
                denied = b'502 Bad Gateway'
                raise
            if method == 'CONNECT':
                writer.write(b'HTTP/1.1 200 Connection Established\r\n\r\n')
                await writer.drain()
            else:
                # Each connection is pinned to one public endpoint. Strip proxy-only
                # headers rather than forwarding them to the website.
                forwarded = [line for line in headers.split(b'\r\n') if line and
                    not line.lower().startswith((b'proxy-authorization:', b'proxy-connection:'))]
                upstream.write(f'{method} {path} HTTP/1.1\r\n'.encode('ascii') +
                               b'\r\n'.join(forwarded) + b'\r\n\r\n')
                await upstream.drain()
            connected = True

            async def copy(source, destination):
                while data := await asyncio.wait_for(source.read(65536), 300):
                    destination.write(data)
                    await destination.drain()

            pumps = [asyncio.create_task(copy(reader, upstream)), asyncio.create_task(copy(remote, writer))]
            try:
                await asyncio.wait(pumps, return_when=asyncio.FIRST_COMPLETED)
            finally:
                for pump in pumps:
                    pump.cancel()
                await asyncio.gather(*pumps, return_exceptions=True)
        except (ValueError, OSError, TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            if not connected:
                with contextlib.suppress(OSError):
                    writer.write(b'HTTP/1.1 ' + denied + b'\r\nConnection: close\r\nContent-Length: 0\r\n\r\n')
                    await writer.drain()
        finally:
            for stream in (upstream, writer):
                if stream is not None:
                    stream.close()
                    with contextlib.suppress(OSError, TimeoutError):
                        await asyncio.wait_for(stream.wait_closed(), 2)


async def socks_connect(port: int, host: str, target_port: int, timeout: float = 15):
    """A TCP stream to host:target_port through the SOCKS5 server on 127.0.0.1:port. The name is
    resolved at the far end, so a site's CDN answers for the city, not for home."""
    async with asyncio.timeout(timeout):
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            writer.write(b"\x05\x01\x00")
            await writer.drain()
            if await reader.readexactly(2) != b"\x05\x00":
                raise OSError("SOCKS refused")
            name = host.encode("idna")
            if not 0 < len(name) < 256:
                raise OSError("Bad host")
            writer.write(b"\x05\x01\x00\x03" + bytes([len(name)]) + name + struct.pack(">H", target_port))
            await writer.drain()
            head = await reader.readexactly(4)
            if head[1] != 0:
                raise OSError("Tunnel could not reach the site")
            skip = {1: 4, 4: 16}.get(head[3])
            if skip is None:
                skip = (await reader.readexactly(1))[0]
            await reader.readexactly(skip + 2)
            return reader, writer
        except BaseException:
            writer.close()
            raise
