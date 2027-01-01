#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import sys
import socket
import struct
import hashlib
import base64
import asyncio
import aiohttp
import logging
import ipaddress
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from aiohttp import web
try:
    import ss_aead
except Exception:
    ss_aead = None

# 环境变量
UUID = os.environ.get('UUID', '7bd180e8-1142-4387-93f5-03e8d750a896')   # 节点UUID
NEZHA_SERVER = os.environ.get('NEZHA_SERVER', '')    # 哪吒v0填写格式: nezha.xxx.com  哪吒v1填写格式: nezha.xxx.com:8008
NEZHA_PORT = os.environ.get('NEZHA_PORT', '')        # 哪吒v1请留空，哪吒v0 agent端口
NEZHA_KEY = os.environ.get('NEZHA_KEY', '')          # 哪吒v0或v1密钥，哪吒面板后台命令里获取
DOMAIN = os.environ.get('DOMAIN', '')                # 项目分配的域名或反代后的域名,不包含https://前缀,例如: domain.xxx.com
SUB_PATH = os.environ.get('SUB_PATH', 'sub')         # 节点订阅token
NAME = os.environ.get('NAME', '')                    # 节点名称
WSPATH = os.environ.get('WSPATH', UUID[:8])          # 节点路径
PORT = int(os.environ.get('SERVER_PORT') or os.environ.get('PORT') or 3000)  # http和ws端口，默认自动优先获取容器分配的端口
AUTO_ACCESS = os.environ.get('AUTO_ACCESS', '').lower() == 'true' # 自动访问保活,默认关闭,true开启,false关闭,需同时填写DOMAIN变量
DEBUG = os.environ.get('DEBUG', '').lower() == 'true' # 保持默认,调试使用,true开启调试

# 全局变量
CurrentDomain = DOMAIN
CurrentPort = 443
Tls = 'tls'
ISP = ''

# dns server
DNS_SERVERS = ['8.8.4.4', '1.1.1.1']
BLOCKED_DOMAINS = [
    'speedtest.net', 'fast.com', 'speedtest.cn', 'speed.cloudflare.com', 'speedof.me',
    'testmy.net', 'bandwidth.place', 'speed.io', 'librespeed.org', 'speedcheck.org'
]

# 日志级别
log_level = logging.DEBUG if DEBUG else logging.INFO
logging.basicConfig(
    level=log_level,
    format='%(asctime)s - %(levelname)s - %(message)s'
)

# 禁用访问,连接等日志
logging.getLogger('aiohttp.access').setLevel(logging.WARNING)
logging.getLogger('aiohttp.server').setLevel(logging.WARNING)
logging.getLogger('aiohttp.client').setLevel(logging.WARNING)
logging.getLogger('aiohttp.internal').setLevel(logging.WARNING)
logging.getLogger('aiohttp.websocket').setLevel(logging.WARNING)

logger = logging.getLogger(__name__)

# Pure-Python SS crypto must never run on the event loop: on a throttled
# free host it delays WS ping/pong and frame writes until the edge proxy
# drops the connection (1006) mid-download. A small dedicated pool keeps
# the loop responsive; aggregate crypto throughput is CPU-bound anyway,
# so more workers would only contend for the GIL/CPU quota.
_SS_CRYPTO_EXECUTOR = ThreadPoolExecutor(
    max_workers=2, thread_name_prefix='ss-crypto')
_SS_PURE = ss_aead is not None and ss_aead.BACKEND == 'pure-python'

async def _ss_crypto(func, data):
    if _SS_PURE:
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(_SS_CRYPTO_EXECUTOR, func, data)
    return func(data)

def _ws_write_buffer_size(websocket):
    writer = getattr(websocket, '_writer', None)
    transport = getattr(writer, 'transport', None)
    try:
        return transport.get_write_buffer_size() if transport else 0
    except Exception:
        return 0

async def _ws_backpressure(websocket, limit=131072):
    # aiohttp send_bytes() only queues into the transport; without this
    # a fast target + slow client grows an unbounded buffer and the edge
    # sees a burst then a stall. Wait (without blocking the loop) until
    # the socket has drained to a sane level before reading more TCP.
    while _ws_write_buffer_size(websocket) > limit:
        if websocket.closed:
            raise ConnectionResetError('websocket closed')
        await asyncio.sleep(0.005)

def is_port_available(port, host='0.0.0.0'):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind((host, port))
            return True
        except OSError:
            return False

def find_available_port(start_port, max_attempts=100):
    for port in range(start_port, start_port + max_attempts):
        if is_port_available(port):
            return port
    return None

def is_blocked_domain(host: str) -> bool:
    if not host:
        return False
    host_lower = host.lower()
    return any(host_lower == blocked or host_lower.endswith('.' + blocked) 
              for blocked in BLOCKED_DOMAINS)

async def get_isp():
    global ISP
    try:
        async with aiohttp.ClientSession() as session:
            async with session.get('https://api.ip.sb/geoip', 
                                 headers={'User-Agent': 'Mozilla/5.0'},
                                 timeout=3) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    ISP = f"{data.get('country_code', '')}-{data.get('isp', '')}".replace(' ', '_')
                    return
    except:
        pass
    
    try:
        async with aiohttp.ClientSession() as session:
            async with session.get('http://ip-api.com/json',
                                 headers={'User-Agent': 'Mozilla/5.0'},
                                 timeout=3) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    ISP = f"{data.get('countryCode', '')}-{data.get('org', '')}".replace(' ', '_')
                    return
    except:
        pass
    
    ISP = 'Unknown'

async def get_ip():
    global CurrentDomain, Tls, CurrentPort
    if not DOMAIN or DOMAIN == 'your-domain.com':
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get('https://api-ipv4.ip.sb/ip', timeout=5) as resp:
                    if resp.status == 200:
                        ip = await resp.text()
                        CurrentDomain = ip.strip()
                        Tls = 'none'
                        CurrentPort = PORT
        except Exception as e:
            logger.error(f'Failed to get IP: {e}')
            CurrentDomain = 'change-your-domain.com'
            Tls = 'tls'
            CurrentPort = 443
    else:
        CurrentDomain = DOMAIN
        Tls = 'tls'
        CurrentPort = 443

# DNS cache: host -> (resolved, expiry). Positive answers cached for the
# record TTL (clamped 60-600s); DoH failures cached briefly (60s) so a
# broken DoH path is not retried on every connection. Entries are dropped
# if connecting to a cached address fails (see open_target).
_dns_cache = {}
_dns_session = None

async def resolve_host(host: str) -> str:
    global _dns_session
    try:
        ipaddress.ip_address(host)
        return host
    except Exception:
        pass
    now = time.monotonic()
    hit = _dns_cache.get(host)
    if hit is not None and hit[1] > now:
        return hit[0]
    resolved = host
    ttl = 60  # fallback / negative cache
    try:
        if _dns_session is None or _dns_session.closed:
            _dns_session = aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=5))
        url = f'https://dns.google/resolve?name={host}&type=A'
        async with _dns_session.get(url) as resp:
            if resp.status == 200:
                data = await resp.json()
                if data.get('Status') == 0 and data.get('Answer'):
                    for answer in data['Answer']:
                        if answer.get('type') == 1:
                            resolved = answer.get('data')
                            ttl = max(60, min(600, int(answer.get('TTL', 300))))
                            break
    except Exception:
        pass
    if len(_dns_cache) > 4096:
        _dns_cache.clear()
    _dns_cache[host] = (resolved, now + ttl)
    return resolved

def _set_nodelay(writer):
    try:
        sock = writer.transport.get_extra_info('socket')
        if sock is not None:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except Exception:
        pass

async def open_target(host: str, port: int):
    """Connect to host:port via cached DNS; on failure with a cached IP,
    invalidate and retry once with the hostname (system resolver)."""
    resolved = await resolve_host(host)
    try:
        reader, writer = await asyncio.open_connection(resolved, port)
    except OSError:
        if resolved == host:
            raise
        _dns_cache.pop(host, None)
        reader, writer = await asyncio.open_connection(host, port)
    _set_nodelay(writer)
    return reader, writer

async def relay_ws_tcp(websocket, reader, writer, initial: bytes = b''):
    """Bidirectional WS<->TCP relay with 64KB reads and drain only when
    the write buffer grows large. Ends (and cleans up) as soon as either
    direction finishes, instead of waiting for both."""
    if initial:
        writer.write(initial)
        if writer.transport.get_write_buffer_size() > 262144:
            await writer.drain()

    async def ws_to_tcp():
        try:
            async for msg in websocket:
                if msg.type == aiohttp.WSMsgType.BINARY:
                    writer.write(msg.data)
                    if writer.transport.get_write_buffer_size() > 262144:
                        await writer.drain()
        except Exception:
            pass

    async def tcp_to_ws():
        try:
            while True:
                data = await reader.read(65536)
                if not data:
                    break
                await websocket.send_bytes(data)
                await _ws_backpressure(websocket)
        except Exception:
            pass

    tasks = [asyncio.ensure_future(ws_to_tcp()),
             asyncio.ensure_future(tcp_to_ws())]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        try:
            writer.close()
        except Exception:
            pass
        try:
            await websocket.close()
        except Exception:
            pass

class ProxyHandler:
    def __init__(self, uuid: str):
        self.uuid = uuid
        self.uuid_bytes = bytes.fromhex(uuid)
        
    async def handle_vless(self, websocket, first_msg: bytes) -> bool:
        """处理VLS协议"""
        try:
            if len(first_msg) < 18 or first_msg[0] != 0:
                return False
            
            # 验证UUID
            if first_msg[1:17] != self.uuid_bytes:
                return False
            
            i = first_msg[17] + 19
            if i + 3 > len(first_msg):
                return False
            
            port = struct.unpack('!H', first_msg[i:i+2])[0]
            i += 2
            atyp = first_msg[i]
            i += 1
            
            # 解析地址
            host = ''
            if atyp == 1:  # IPv4
                if i + 4 > len(first_msg):
                    return False
                host = '.'.join(str(b) for b in first_msg[i:i+4])
                i += 4
            elif atyp == 2:  # 域名
                if i >= len(first_msg):
                    return False
                host_len = first_msg[i]
                i += 1
                if i + host_len > len(first_msg):
                    return False
                host = first_msg[i:i+host_len].decode()
                i += host_len
            elif atyp == 3:  # IPv6
                if i + 16 > len(first_msg):
                    return False
                host = ':'.join(f'{(first_msg[j] << 8) + first_msg[j+1]:04x}' 
                              for j in range(i, i+16, 2))
                i += 16
            else:
                return False
            
            if is_blocked_domain(host):
                await websocket.close()
                return False
            
            await websocket.send_bytes(bytes([0, 0]))

            try:
                reader, writer = await open_target(host, port)
                await relay_ws_tcp(websocket, reader, writer, first_msg[i:])

            except Exception as e:
                if DEBUG:
                    logger.error(f"Connection error: {e}")
            
            return True
            
        except Exception as e:
            if DEBUG:
                logger.error(f"VLESS handler error: {e}")
            return False
    
    async def handle_trojan(self, websocket, first_msg: bytes) -> bool:
        """处理Tro协议"""
        try:
            if len(first_msg) < 58:
                return False
            
            received_hash_bytes = first_msg[:56]
            
            # 验证密码 - 支持标准UUID和无短横线UUID
            hash_obj1 = hashlib.sha224()
            hash_obj1.update(self.uuid.encode())
            expected_hash_hex1 = hash_obj1.hexdigest()
            
            # 尝试使用标准UUID（带短横线）
            standard_uuid = UUID
            hash_obj2 = hashlib.sha224()
            hash_obj2.update(standard_uuid.encode())
            expected_hash_hex2 = hash_obj2.hexdigest()
            
            # 转换为hex字符串进行比较
            received_hash_hex = received_hash_bytes.decode('ascii', errors='ignore')
            
            # 检查是否匹配任一UUID格式
            if received_hash_hex != expected_hash_hex1 and received_hash_hex != expected_hash_hex2:
                return False
            
            offset = 56
            if first_msg[offset:offset+2] == b'\r\n':
                offset += 2
            
            cmd = first_msg[offset]
            if cmd != 1:
                return False
            offset += 1
            
            atyp = first_msg[offset]
            offset += 1
            
            # 解析地址
            host = ''
            if atyp == 1:  # IPv4
                host = '.'.join(str(b) for b in first_msg[offset:offset+4])
                offset += 4
            elif atyp == 3:  # 域名
                host_len = first_msg[offset]
                offset += 1
                host = first_msg[offset:offset+host_len].decode()
                offset += host_len
            elif atyp == 4:  # IPv6
                host = ':'.join(f'{(first_msg[j] << 8) + first_msg[j+1]:04x}' 
                              for j in range(offset, offset+16, 2))
                offset += 16
            else:
                return False
            
            port = struct.unpack('!H', first_msg[offset:offset+2])[0]
            offset += 2
            
            if first_msg[offset:offset+2] == b'\r\n':
                offset += 2
            
            if is_blocked_domain(host):
                await websocket.close()
                return False
            
            try:
                reader, writer = await open_target(host, port)
                await relay_ws_tcp(websocket, reader, writer, first_msg[offset:])

            except Exception as e:
                if DEBUG:
                    logger.error(f"Connection error: {e}")
            
            return True
            
        except Exception as e:
            if DEBUG:
                logger.error(f"Tro handler error: {e}")
            return False
    
    @staticmethod
    def _ss_parse_header(data: bytes):
        """Return (host, port, offset), None if invalid, 'incomplete' if short."""
        if not data:
            return 'incomplete'
        atyp = data[0]
        offset = 1
        if atyp == 1:
            if len(data) < offset + 4 + 2:
                return 'incomplete'
            host = '.'.join(str(b) for b in data[offset:offset+4])
            offset += 4
        elif atyp == 3:
            if len(data) < offset + 1:
                return 'incomplete'
            host_len = data[offset]
            offset += 1
            if host_len == 0:
                return None
            if len(data) < offset + host_len + 2:
                return 'incomplete'
            try:
                host = data[offset:offset+host_len].decode()
            except UnicodeDecodeError:
                return None
            offset += host_len
        elif atyp == 4:
            if len(data) < offset + 16 + 2:
                return 'incomplete'
            host = ':'.join(f'{(data[j] << 8) + data[j+1]:04x}'
                            for j in range(offset, offset+16, 2))
            offset += 16
        else:
            return None
        port = struct.unpack('!H', data[offset:offset+2])[0]
        offset += 2
        if port == 0:
            return None
        return (host, port, offset)

    async def handle_shadowsocks(self, websocket, first_msg: bytes,
                                 decryptor=None, plain_prefix: bytes = None) -> bool:
        """SS over WS. AEAD (chacha20-ietf-poly1305) when decryptor is given
        (plain_prefix = already-decrypted header+payload); otherwise the
        legacy plaintext 'none' mode, kept for existing manual configs."""
        try:
            data = plain_prefix if plain_prefix is not None else first_msg
            parsed = self._ss_parse_header(data)
            if parsed is None or parsed == 'incomplete':
                return False
            host, port, offset = parsed
            if is_blocked_domain(host):
                await websocket.close()
                return False
            encryptor = ss_aead.SSEncryptor(UUID) if decryptor is not None else None
            try:
                reader, writer = await open_target(host, port)
                if offset < len(data):
                    writer.write(data[offset:])
                    await writer.drain()

                # Pure-Python AEAD runs in a dedicated thread pool (see
                # _ss_crypto): even 8KB slices with sleep(0) still left
                # the loop starved under Wasmer CPU throttling, and SS
                # downloads kept dying with WS 1006 while VLESS (no
                # crypto) completed. Off-loop crypto + no permessage-
                # deflate (see websocket_handler) + explicit send-buffer
                # backpressure keep ping/pong and frames flowing.
                async def forward_ws_to_tcp():
                    try:
                        async for msg in websocket:
                            if msg.type == aiohttp.WSMsgType.BINARY:
                                if decryptor is None:
                                    writer.write(msg.data)
                                else:
                                    for i in range(0, len(msg.data), 32768):
                                        piece = await _ss_crypto(
                                            decryptor.feed,
                                            msg.data[i:i + 32768])
                                        if piece:
                                            writer.write(piece)
                                if writer.transport.get_write_buffer_size() > 131072:
                                    await writer.drain()
                    except Exception:
                        pass
                    finally:
                        try:
                            writer.close()
                        except Exception:
                            pass

                async def forward_tcp_to_ws():
                    try:
                        while True:
                            chunk = await reader.read(
                                32768 if encryptor is not None else 65536)
                            if not chunk:
                                break
                            if encryptor is None:
                                await websocket.send_bytes(chunk)
                            else:
                                await websocket.send_bytes(
                                    await _ss_crypto(encryptor.encrypt, chunk))
                            await _ws_backpressure(websocket)
                    except Exception:
                        pass
                    finally:
                        try:
                            await websocket.close()
                        except Exception:
                            pass

                await asyncio.gather(forward_ws_to_tcp(), forward_tcp_to_ws())
            except Exception as e:
                if DEBUG:
                    logger.error(f"Connection error: {e}")
            return True
        except Exception as e:
            if DEBUG:
                logger.error(f"Shadowsocks handler error: {e}")
            return False

    async def handle_ss_dispatch(self, websocket, first_msg: bytes) -> bool:
        """Try AEAD first (authenticated, so no false positives); fall back
        to legacy plaintext when authentication fails. Buffers fragmented
        first frames until the first AEAD chunk can be verified."""
        if ss_aead is None:
            if first_msg and first_msg[0] in (1, 3, 4):
                return await self.handle_shadowsocks(websocket, first_msg)
            return False
        decryptor = ss_aead.SSDecryptor(UUID)
        raw_parts = [first_msg]
        plain = b''
        msg = first_msg
        for attempt in range(128):
            try:
                plain += await _ss_crypto(decryptor.feed, msg)
            except ValueError:
                break  # not AEAD -> plaintext fallback below
            if plain:
                parsed = self._ss_parse_header(plain)
                if parsed is None:
                    return False
                if parsed != 'incomplete':
                    return await self.handle_shadowsocks(
                        websocket, first_msg, decryptor=decryptor,
                        plain_prefix=plain)
            # Need more bytes. If the length chunk already authenticated,
            # this is certainly AEAD; otherwise it may be a small plaintext
            # first frame, so wait only briefly before falling back.
            confirmed = decryptor._want is not None
            timeout = 5 if confirmed else 1
            try:
                nxt = await asyncio.wait_for(websocket.receive(), timeout=timeout)
            except asyncio.TimeoutError:
                break
            if nxt.type != aiohttp.WSMsgType.BINARY:
                return False
            msg = nxt.data
            raw_parts.append(msg)
            if sum(len(x) for x in raw_parts) > 1048576:
                return False
        # Plaintext fallback: replay everything already received as one stream.
        raw = b''.join(raw_parts)
        if raw and raw[0] in (1, 3, 4):
            return await self.handle_shadowsocks(websocket, raw)
        return False

def _early_data(request):
    """Xray/sing-box WS early data: the client puts ?ed=N in its config
    path (stripped before dialing) and sends the first payload
    base64url-encoded in Sec-WebSocket-Protocol. Returns
    (protocol_to_echo, payload) or (None, None). Only accepted when the
    payload plausibly starts a known protocol for this UUID, so ordinary
    subprotocol negotiation is unaffected."""
    proto = request.headers.get('Sec-WebSocket-Protocol', '').strip()
    if not proto or len(proto) > 4096:
        return None, None
    try:
        payload = base64.urlsafe_b64decode(proto + '=' * (-len(proto) % 4))
    except Exception:
        return None, None
    if not payload or len(payload) > 2048:
        return None, None
    uuid_bytes = bytes.fromhex(UUID.replace('-', ''))
    is_vless = len(payload) > 17 and payload[0] == 0 and payload[1:17] == uuid_bytes
    is_trojan = len(payload) >= 58 and payload[:56] in (
        hashlib.sha224(UUID.encode()).hexdigest().encode(),
        hashlib.sha224(UUID.replace('-', '').encode()).hexdigest().encode())
    is_ss = payload[0] in (1, 3, 4) and len(payload) >= 7
    # SS plaintext/AEAD first bytes are ambiguous; require the stronger
    # VLESS/Trojan checks, or an explicit ?ed= in the request.
    if is_vless or is_trojan or (is_ss and 'ed' in request.query):
        return proto, payload
    return None, None

async def websocket_handler(request):
    # TCP_NODELAY on the client-facing socket: small WS frames (ping,
    # game traffic) should not wait for Nagle coalescing.
    try:
        sock = request.transport.get_extra_info('socket')
        if sock is not None:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except Exception:
        pass
    ed_proto, ed_payload = _early_data(request)
    # compress=False: permessage-deflate on already-encrypted SS (and
    # mostly-compressed proxied traffic) only burns scarce free-host CPU
    # in/near the event loop and can stall frames; it buys nothing here.
    # writer_limit small so aiohttp flow control engages early.
    ws = web.WebSocketResponse(
        protocols=[ed_proto] if ed_proto else (),
        heartbeat=10, max_msg_size=4 * 1024 * 1024,
        compress=False, writer_limit=65536)
    await ws.prepare(request)
    CUUID = UUID.replace('-', '')
    path = request.path

    if f'/{WSPATH}' not in path:
        await ws.close()
        return ws

    proxy = ProxyHandler(CUUID)

    try:
        if ed_payload is not None:
            msg_data = ed_payload
        else:
            first_msg = await asyncio.wait_for(ws.receive(), timeout=5)
            if first_msg.type != aiohttp.WSMsgType.BINARY:
                await ws.close()
                return ws
            msg_data = first_msg.data
        
        # 尝试VLS
        if len(msg_data) > 17 and msg_data[0] == 0:
            if await proxy.handle_vless(ws, msg_data):
                return ws
        
        # 尝试Tro
        if len(msg_data) >= 58:
            if await proxy.handle_trojan(ws, msg_data):
                return ws
        
        # 尝试ss (AEAD first, plaintext fallback)
        if len(msg_data) > 0:
            if await proxy.handle_ss_dispatch(ws, msg_data):
                return ws
        
        await ws.close()
        
    except asyncio.TimeoutError:
        await ws.close()
    except Exception as e:
        if DEBUG:
            logger.error(f"WebSocket handler error: {e}")
        await ws.close()
    
    return ws

async def http_handler(request):
    if request.path == '/':
        try:
            with open('index.html', 'r', encoding='utf-8') as f:
                content = f.read()
            return web.Response(text=content, content_type='text/html')
        except:
            return web.Response(text='Hello world!', content_type='text/html')
    
    elif request.path == f'/{SUB_PATH}':
        await get_isp()
        await get_ip()
        
        name_part = f"{NAME}-{ISP}" if NAME else ISP
        tls_param = 'tls' if Tls == 'tls' else 'none'
        ss_tls_param = 'tls;' if Tls == 'tls' else ''
        
        # 生成配置链接
        vless_url = f"vless://{UUID}@{CurrentDomain}:{CurrentPort}?encryption=none&security={tls_param}&sni={CurrentDomain}&fp=chrome&type=ws&host={CurrentDomain}&path=%2F{WSPATH}%3Fed%3D2048#{name_part}"
        trojan_url = f"trojan://{UUID}@{CurrentDomain}:{CurrentPort}?security={tls_param}&sni={CurrentDomain}&fp=chrome&type=ws&host={CurrentDomain}&path=%2F{WSPATH}%3Fed%3D2048#{name_part}"
        
        ss_method = 'chacha20-ietf-poly1305' if ss_aead is not None else 'none'
        ss_method_password = base64.urlsafe_b64encode(f"{ss_method}:{UUID}".encode()).decode().rstrip('=')
        ss_url = f"ss://{ss_method_password}@{CurrentDomain}:{CurrentPort}?plugin=v2ray-plugin;mode%3Dwebsocket;host%3D{CurrentDomain};path%3D%2F{WSPATH};{ss_tls_param}sni%3D{CurrentDomain};skip-cert-verify%3Dtrue;mux%3D0#{name_part}"
        
        subscription = f"{vless_url}\n{trojan_url}\n{ss_url}"
        base64_content = base64.b64encode(subscription.encode()).decode()
        
        return web.Response(text=base64_content + '\n', content_type='text/plain')
    
    return web.Response(status=404, text='Not Found\n')

def get_download_url():
    import platform
    arch = platform.machine()
    
    if 'arm' in arch.lower() or 'aarch64' in arch.lower():
        if not NEZHA_PORT:
            return 'https://arm64.eooce.com/v1'
        else:
            return 'https://arm64.eooce.com/agent'
    else:
        if not NEZHA_PORT:
            return 'https://amd64.eooce.com/v1'
        else:
            return 'https://amd64.eooce.com/agent'

async def download_file():
    if not NEZHA_SERVER and not NEZHA_KEY:
        return
    
    try:
        url = get_download_url()
        async with aiohttp.ClientSession() as session:
            async with session.get(url) as resp:
                if resp.status == 200:
                    content = await resp.read()
                    with open('npm', 'wb') as f:
                        f.write(content)
                    os.chmod('npm', 0o755)
                    logger.info('✅ npm downloaded successfully')
    except Exception as e:
        logger.error(f'Download failed: {e}')

async def run_nezha():
    try:
        result = subprocess.run(['ps', 'aux'], capture_output=True, text=True)
        if './npm' in result.stdout and '[n]pm' in result.stdout:
            logger.info('npm is already running, skip...')
            return
    except:
        pass
    
    # 等待文件下载完成
    await download_file()
    
    command = ''
    tls_ports = ['443', '8443', '2096', '2087', '2083', '2053']
    if NEZHA_SERVER and NEZHA_PORT and NEZHA_KEY:
        nezha_tls = '--tls' if NEZHA_PORT in tls_ports else ''
        command = f'nohup ./npm -s {NEZHA_SERVER}:{NEZHA_PORT} -p {NEZHA_KEY} {nezha_tls} --disable-auto-update --report-delay 4 --skip-conn --skip-procs >/dev/null 2>&1 &'
    elif NEZHA_SERVER and NEZHA_KEY:
        if not NEZHA_PORT:
            port = NEZHA_SERVER.split(':')[-1] if ':' in NEZHA_SERVER else ''
            nz_tls = 'true' if port in tls_ports else 'false'
            config = f"""client_secret: {NEZHA_KEY}
debug: false
disable_auto_update: true
disable_command_execute: false
disable_force_update: true
disable_nat: false
disable_send_query: false
gpu: false
insecure_tls: true
ip_report_period: 1800
report_delay: 4
server: {NEZHA_SERVER}
skip_connection_count: true
skip_procs_count: true
temperature: false
tls: {nz_tls}
use_gitee_to_upgrade: false
use_ipv6_country_code: false
uuid: {UUID}"""

            with open('config.yaml', 'w') as f:
                f.write(config)

        command = f'nohup ./npm -c config.yaml >/dev/null 2>&1 &'
    else:
        return
    
    try:
        subprocess.Popen(command, shell=True, executable='/bin/bash')
        logger.info('✅ nz started successfully')
    except Exception as e:
        logger.error(f'Error running nz: {e}')

async def add_access_task():
    if not AUTO_ACCESS or not DOMAIN:
        return
    
    full_url = f"https://{DOMAIN}/{SUB_PATH}"
    try:
        async with aiohttp.ClientSession() as session:
            await session.post("https://oooo.serv00.net/add-url",
                             json={"url": full_url},
                             headers={'Content-Type': 'application/json'})
        logger.info('Automatic Access Task added successfully')
    except:
        pass

def cleanup_files():
    for file in ['npm', 'config.yaml']:
        try:
            if os.path.exists(file):
                os.remove(file)
        except:
            pass

async def main():
    actual_port = PORT
    
    # 检查端口是否可用，如果不可用则查找可用端口
    if not is_port_available(actual_port):
        logger.warning(f"Port {actual_port} is already in use, finding available port...")
        new_port = find_available_port(actual_port + 1)
        if new_port:
            actual_port = new_port
            logger.info(f"Using port {actual_port} instead of {PORT}")
        else:
            logger.error("No available ports found")
            sys.exit(1)
    
    app = web.Application()
    
    # 路由
    app.router.add_get('/', http_handler)
    app.router.add_get(f'/{SUB_PATH}', http_handler)
    app.router.add_get(f'/{WSPATH}', websocket_handler)
    
    # 启动服务
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, '0.0.0.0', actual_port)
    await site.start()
    logger.info(f"✅ server is running on port {actual_port}")
    logger.info(f"SS AEAD backend: {ss_aead.BACKEND if ss_aead else 'unavailable (plaintext only)'}")
    asyncio.create_task(run_nezha())
    async def delayed_cleanup():
        await asyncio.sleep(180)
        cleanup_files()
    
    asyncio.create_task(delayed_cleanup())
    
    await add_access_task()
    
    try:
        await asyncio.Future()
    except KeyboardInterrupt:
        pass
    finally:
        if _dns_session is not None and not _dns_session.closed:
            await _dns_session.close()
        await runner.cleanup()

if __name__ == '__main__':
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\nServer stopped by user")
        cleanup_files()
