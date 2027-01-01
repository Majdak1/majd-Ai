"""Shadowsocks AEAD (chacha20-ietf-poly1305, SIP004) stream codec.

Speed tiers, fastest first, all producing identical wire bytes:
1. OpenSSL EVP via ctypes (libcrypto is already present wherever Python's
   ssl module works; no new dependency). Enabled only after a startup
   self-test against the RFC 8439 vector, including tamper rejection.
   Set env SS_NO_EVP=1 to disable.
2. `cryptography` package if already installed (never required).
3. Pure Python: SWAR ChaCha20 (32 blocks in parallel inside big ints)
   for large inputs, unrolled single-block ChaCha20 for small ones,
   Poly1305 with big-int arithmetic.

Wire format (SIP004): salt | AEAD(len16be) | AEAD(payload) chunks,
payload <= 0x3FFF, nonce = 12-byte little-endian counter incremented
after every AEAD operation (length chunk and payload chunk separately).
"""
import hashlib
import hmac
import os
import struct
import threading

KEY_LEN = 32
SALT_LEN = 32
TAG_LEN = 16
MAX_PAYLOAD = 0x3FFF

# --------------------------------------------------------------------------
# Tier 1: OpenSSL EVP through ctypes.
# Every function gets explicit argtypes: without them ctypes truncates
# 64-bit pointers to C int, which segfaults. That was the earlier crash.
# --------------------------------------------------------------------------
_EVP = None

def _load_evp():
    if os.environ.get("SS_NO_EVP") == "1":
        return None
    try:
        import ctypes
        import ctypes.util
        names = []
        found = ctypes.util.find_library("crypto")
        if found:
            names.append(found)
        names += ["libcrypto.so.3", "libcrypto.so.1.1", "libcrypto.so",
                  "libcrypto.dylib"]
        lib = None
        for name in names:
            try:
                lib = ctypes.CDLL(name)
                break
            except OSError:
                continue
        if lib is None:
            return None
        VP = ctypes.c_void_p
        IP = ctypes.POINTER(ctypes.c_int)
        lib.EVP_CIPHER_CTX_new.argtypes = []
        lib.EVP_CIPHER_CTX_new.restype = VP
        lib.EVP_CIPHER_CTX_free.argtypes = [VP]
        lib.EVP_CIPHER_CTX_free.restype = None
        lib.EVP_CIPHER_CTX_reset.argtypes = [VP]
        lib.EVP_CIPHER_CTX_reset.restype = ctypes.c_int
        lib.EVP_chacha20_poly1305.argtypes = []
        lib.EVP_chacha20_poly1305.restype = VP
        for fn in ("EVP_EncryptInit_ex", "EVP_DecryptInit_ex"):
            f = getattr(lib, fn)
            f.argtypes = [VP, VP, VP, ctypes.c_char_p, ctypes.c_char_p]
            f.restype = ctypes.c_int
        for fn in ("EVP_EncryptUpdate", "EVP_DecryptUpdate"):
            f = getattr(lib, fn)
            f.argtypes = [VP, VP, IP, ctypes.c_char_p, ctypes.c_int]
            f.restype = ctypes.c_int
        for fn in ("EVP_EncryptFinal_ex", "EVP_DecryptFinal_ex"):
            f = getattr(lib, fn)
            f.argtypes = [VP, VP, IP]
            f.restype = ctypes.c_int
        lib.EVP_CIPHER_CTX_ctrl.argtypes = [VP, ctypes.c_int, ctypes.c_int, VP]
        lib.EVP_CIPHER_CTX_ctrl.restype = ctypes.c_int
        cipher = lib.EVP_chacha20_poly1305()
        if not cipher:
            return None
        return (ctypes, lib, cipher)
    except Exception:
        return None

_EVP = _load_evp()
_evp_local = threading.local()

def _evp_ctx():
    ctx = getattr(_evp_local, "ctx", None)
    if ctx is None:
        ctx = _EVP[1].EVP_CIPHER_CTX_new()
        if not ctx:
            raise MemoryError("EVP_CIPHER_CTX_new failed")
        _evp_local.ctx = ctx
    return ctx

def _evp_crypt(key, nonce, data, aad, encrypt):
    ctypes, lib, cipher = _EVP
    ctx = _evp_ctx()
    lib.EVP_CIPHER_CTX_reset(ctx)
    init = lib.EVP_EncryptInit_ex if encrypt else lib.EVP_DecryptInit_ex
    upd = lib.EVP_EncryptUpdate if encrypt else lib.EVP_DecryptUpdate
    fin = lib.EVP_EncryptFinal_ex if encrypt else lib.EVP_DecryptFinal_ex
    # Default IV length for chacha20-poly1305 is 12, matching SS nonces.
    if init(ctx, cipher, None, key, nonce) != 1:
        raise ValueError("EVP init failed")
    out = ctypes.create_string_buffer(len(data) + TAG_LEN)
    outlen = ctypes.c_int(0)
    if aad:
        if upd(ctx, None, ctypes.byref(outlen), aad, len(aad)) != 1:
            raise ValueError("EVP aad failed")
    if encrypt:
        body, tag = data, None
    else:
        body, tag = data[:-TAG_LEN], data[-TAG_LEN:]
    if upd(ctx, out, ctypes.byref(outlen), body, len(body)) != 1:
        raise ValueError("EVP update failed")
    total = outlen.value
    if not encrypt:
        # EVP_CTRL_AEAD_SET_TAG = 0x11
        if lib.EVP_CIPHER_CTX_ctrl(ctx, 0x11, TAG_LEN, tag) != 1:
            raise ValueError("EVP set tag failed")
    finlen = ctypes.c_int(0)
    if fin(ctx, ctypes.byref(out, total), ctypes.byref(finlen)) != 1:
        raise ValueError("AEAD authentication failed")
    total += finlen.value
    result = out.raw[:total]
    if encrypt:
        tagbuf = ctypes.create_string_buffer(TAG_LEN)
        # EVP_CTRL_AEAD_GET_TAG = 0x10
        if lib.EVP_CIPHER_CTX_ctrl(ctx, 0x10, TAG_LEN, tagbuf) != 1:
            raise ValueError("EVP get tag failed")
        result += tagbuf.raw
    return result

def _evp_self_test():
    key = bytes.fromhex(
        "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
    nonce = bytes.fromhex("070000004041424344454647")
    aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    pt = (b"Ladies and Gentlemen of the class of '99: If I could offer you "
          b"only one tip for the future, sunscreen would be it.")
    ct = _evp_crypt(key, nonce, pt, aad, True)
    if ct[-TAG_LEN:].hex() != "1ae10b594f09e26a7e902ecbd0600691":
        return False
    if _evp_crypt(key, nonce, ct, aad, False) != pt:
        return False
    try:
        _evp_crypt(key, nonce, ct[:-1] + bytes([ct[-1] ^ 1]), aad, False)
        return False
    except ValueError:
        return True

if _EVP is not None:
    try:
        if not _evp_self_test():
            _EVP = None
    except Exception:
        _EVP = None

# Tier 2: cryptography, only if already installed.
try:
    from cryptography.hazmat.primitives.ciphers.aead import (
        ChaCha20Poly1305 as _Fast)
except Exception:
    _Fast = None

BACKEND = "evp" if _EVP is not None else (
    "cryptography" if _Fast is not None else "pure-python")

# --------------------------------------------------------------------------
# Tier 3: pure Python ChaCha20.
# --------------------------------------------------------------------------
_M = 0xFFFFFFFF

def _chacha_block(key, counter, nonce):
    """Single unrolled ChaCha20 block (RFC 8439)."""
    k0, k1, k2, k3, k4, k5, k6, k7 = struct.unpack("<8I", key)
    n0, n1, n2 = struct.unpack("<3I", nonce)
    x0, x1, x2, x3 = 0x61707865, 0x3320646E, 0x79622D32, 0x6B206574
    x4, x5, x6, x7, x8, x9, x10, x11 = k0, k1, k2, k3, k4, k5, k6, k7
    x12, x13, x14, x15 = counter, n0, n1, n2
    M = _M
    for _ in range(10):
        x0 = (x0 + x4) & M; x12 ^= x0; x12 = ((x12 << 16) | (x12 >> 16)) & M
        x8 = (x8 + x12) & M; x4 ^= x8; x4 = ((x4 << 12) | (x4 >> 20)) & M
        x0 = (x0 + x4) & M; x12 ^= x0; x12 = ((x12 << 8) | (x12 >> 24)) & M
        x8 = (x8 + x12) & M; x4 ^= x8; x4 = ((x4 << 7) | (x4 >> 25)) & M
        x1 = (x1 + x5) & M; x13 ^= x1; x13 = ((x13 << 16) | (x13 >> 16)) & M
        x9 = (x9 + x13) & M; x5 ^= x9; x5 = ((x5 << 12) | (x5 >> 20)) & M
        x1 = (x1 + x5) & M; x13 ^= x1; x13 = ((x13 << 8) | (x13 >> 24)) & M
        x9 = (x9 + x13) & M; x5 ^= x9; x5 = ((x5 << 7) | (x5 >> 25)) & M
        x2 = (x2 + x6) & M; x14 ^= x2; x14 = ((x14 << 16) | (x14 >> 16)) & M
        x10 = (x10 + x14) & M; x6 ^= x10; x6 = ((x6 << 12) | (x6 >> 20)) & M
        x2 = (x2 + x6) & M; x14 ^= x2; x14 = ((x14 << 8) | (x14 >> 24)) & M
        x10 = (x10 + x14) & M; x6 ^= x10; x6 = ((x6 << 7) | (x6 >> 25)) & M
        x3 = (x3 + x7) & M; x15 ^= x3; x15 = ((x15 << 16) | (x15 >> 16)) & M
        x11 = (x11 + x15) & M; x7 ^= x11; x7 = ((x7 << 12) | (x7 >> 20)) & M
        x3 = (x3 + x7) & M; x15 ^= x3; x15 = ((x15 << 8) | (x15 >> 24)) & M
        x11 = (x11 + x15) & M; x7 ^= x11; x7 = ((x7 << 7) | (x7 >> 25)) & M
        x0 = (x0 + x5) & M; x15 ^= x0; x15 = ((x15 << 16) | (x15 >> 16)) & M
        x10 = (x10 + x15) & M; x5 ^= x10; x5 = ((x5 << 12) | (x5 >> 20)) & M
        x0 = (x0 + x5) & M; x15 ^= x0; x15 = ((x15 << 8) | (x15 >> 24)) & M
        x10 = (x10 + x15) & M; x5 ^= x10; x5 = ((x5 << 7) | (x5 >> 25)) & M
        x1 = (x1 + x6) & M; x12 ^= x1; x12 = ((x12 << 16) | (x12 >> 16)) & M
        x11 = (x11 + x12) & M; x6 ^= x11; x6 = ((x6 << 12) | (x6 >> 20)) & M
        x1 = (x1 + x6) & M; x12 ^= x1; x12 = ((x12 << 8) | (x12 >> 24)) & M
        x11 = (x11 + x12) & M; x6 ^= x11; x6 = ((x6 << 7) | (x6 >> 25)) & M
        x2 = (x2 + x7) & M; x13 ^= x2; x13 = ((x13 << 16) | (x13 >> 16)) & M
        x8 = (x8 + x13) & M; x7 ^= x8; x7 = ((x7 << 12) | (x7 >> 20)) & M
        x2 = (x2 + x7) & M; x13 ^= x2; x13 = ((x13 << 8) | (x13 >> 24)) & M
        x8 = (x8 + x13) & M; x7 ^= x8; x7 = ((x7 << 7) | (x7 >> 25)) & M
        x3 = (x3 + x4) & M; x14 ^= x3; x14 = ((x14 << 16) | (x14 >> 16)) & M
        x9 = (x9 + x14) & M; x4 ^= x9; x4 = ((x4 << 12) | (x4 >> 20)) & M
        x3 = (x3 + x4) & M; x14 ^= x3; x14 = ((x14 << 8) | (x14 >> 24)) & M
        x9 = (x9 + x14) & M; x4 ^= x9; x4 = ((x4 << 7) | (x4 >> 25)) & M
    return struct.pack(
        "<16I",
        (x0 + 0x61707865) & M, (x1 + 0x3320646E) & M,
        (x2 + 0x79622D32) & M, (x3 + 0x6B206574) & M,
        (x4 + k0) & M, (x5 + k1) & M, (x6 + k2) & M, (x7 + k3) & M,
        (x8 + k4) & M, (x9 + k5) & M, (x10 + k6) & M, (x11 + k7) & M,
        (x12 + counter) & M, (x13 + n0) & M, (x14 + n1) & M, (x15 + n2) & M)

# SWAR: many ChaCha blocks at once, one 32-bit lane per 64-bit slot of a
# big int. Lane additions cannot carry into the next lane (sum < 2^33),
# and the mask after each rotation discards spill between lanes.
_QR = ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
       (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14))
_SWAR_CACHE = {}

def _swar_params(b):
    params = _SWAR_CACHE.get(b)
    if params is None:
        mask = sum(0xFFFFFFFF << (64 * i) for i in range(b))
        rep = sum(1 << (64 * i) for i in range(b))
        ctr_off = sum(i << (64 * i) for i in range(b))
        params = (mask, rep, ctr_off)
        _SWAR_CACHE[b] = params
    return params

def _chacha_blocks_swar(key, counter, nonce, b=32):
    """Keystream for b consecutive blocks starting at counter."""
    MASK, REP, CTR_OFF = _swar_params(b)
    k = struct.unpack("<8I", key)
    n = struct.unpack("<3I", nonce)
    init = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574) + k + (0,) + n
    x = [v * REP for v in init]
    x[12] = counter * REP + CTR_OFF
    s = x[:]
    for _ in range(10):
        for a, bb, c, d in _QR:
            x[a] = (x[a] + x[bb]) & MASK; x[d] ^= x[a]
            x[d] = ((x[d] << 16) | (x[d] >> 16)) & MASK
            x[c] = (x[c] + x[d]) & MASK; x[bb] ^= x[c]
            x[bb] = ((x[bb] << 12) | (x[bb] >> 20)) & MASK
            x[a] = (x[a] + x[bb]) & MASK; x[d] ^= x[a]
            x[d] = ((x[d] << 8) | (x[d] >> 24)) & MASK
            x[c] = (x[c] + x[d]) & MASK; x[bb] ^= x[c]
            x[bb] = ((x[bb] << 7) | (x[bb] >> 25)) & MASK
    x = [(x[i] + s[i]) & MASK for i in range(16)]
    out = bytearray()
    for i in range(b):
        sh = 64 * i
        out += struct.pack("<16I", *[((x[w] >> sh) & _M) for w in range(16)])
    return bytes(out)

def _chacha_xor(key, nonce, data, counter=1):
    nblocks = (len(data) + 63) // 64
    parts = []
    done = 0
    while done < nblocks:
        remaining = nblocks - done
        for b in (32, 16, 8, 4):
            if remaining >= b:
                parts.append(_chacha_blocks_swar(key, counter + done, nonce, b))
                done += b
                break
        else:
            parts.append(_chacha_block(key, counter + done, nonce))
            done += 1
    keystream = b"".join(parts)
    return (int.from_bytes(data, "little")
            ^ int.from_bytes(keystream[:len(data)], "little")
            ).to_bytes(len(data), "little")

# ---------- Poly1305 (RFC 8439) ----------
def _poly1305_mac(msg, key32):
    r = int.from_bytes(key32[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key32[16:], "little")
    p = (1 << 130) - 5
    acc = 0
    for off in range(0, len(msg), 16):
        chunk = msg[off:off + 16]
        n = int.from_bytes(chunk, "little") + (1 << (8 * len(chunk)))
        acc = ((acc + n) * r) % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")

def _pad16(x):
    return b"" if len(x) % 16 == 0 else b"\x00" * (16 - len(x) % 16)

def _pure_encrypt(key, nonce, plaintext, aad=b""):
    otk = _chacha_block(key, 0, nonce)[:32]
    ct = _chacha_xor(key, nonce, plaintext, 1)
    mac_data = (aad + _pad16(aad) + ct + _pad16(ct)
                + struct.pack("<QQ", len(aad), len(ct)))
    return ct + _poly1305_mac(mac_data, otk)

def _pure_decrypt(key, nonce, ct_with_tag, aad=b""):
    ct, tag = ct_with_tag[:-TAG_LEN], ct_with_tag[-TAG_LEN:]
    otk = _chacha_block(key, 0, nonce)[:32]
    mac_data = (aad + _pad16(aad) + ct + _pad16(ct)
                + struct.pack("<QQ", len(aad), len(ct)))
    if not hmac.compare_digest(_poly1305_mac(mac_data, otk), tag):
        raise ValueError("AEAD authentication failed")
    return _chacha_xor(key, nonce, ct, 1)

def aead_encrypt(key, nonce, plaintext, aad=b""):
    if _EVP is not None:
        return _evp_crypt(key, nonce, plaintext, aad, True)
    if _Fast is not None:
        return _Fast(key).encrypt(nonce, plaintext, aad)
    return _pure_encrypt(key, nonce, plaintext, aad)

def aead_decrypt(key, nonce, ct_with_tag, aad=b""):
    if len(ct_with_tag) < TAG_LEN:
        raise ValueError("ciphertext too short")
    if _EVP is not None:
        return _evp_crypt(key, nonce, ct_with_tag, aad, False)
    if _Fast is not None:
        return _Fast(key).decrypt(nonce, ct_with_tag, aad)
    return _pure_decrypt(key, nonce, ct_with_tag, aad)

# ---------- Shadowsocks key derivation ----------
def evp_bytes_to_key(password: bytes, key_len=KEY_LEN):
    out, prev = b"", b""
    while len(out) < key_len:
        prev = hashlib.md5(prev + password).digest()
        out += prev
    return out[:key_len]

def hkdf_sha1(ikm, salt, info, length):
    prk = hmac.new(salt, ikm, hashlib.sha1).digest()
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha1).digest()
        out += t
        i += 1
    return out[:length]

def _subkey(password: str, salt: bytes):
    return hkdf_sha1(evp_bytes_to_key(password.encode()), salt,
                     b"ss-subkey", KEY_LEN)

class _Nonce:
    __slots__ = ("n",)
    def __init__(self):
        self.n = 0
    def next(self):
        v = self.n.to_bytes(12, "little")
        self.n += 1
        return v

class SSEncryptor:
    """Feed plaintext, get wire bytes. First call prepends the salt."""
    def __init__(self, password: str, salt: bytes = None):
        self.salt = salt or os.urandom(SALT_LEN)
        self.key = _subkey(password, self.salt)
        self.nonce = _Nonce()
        self._sent_salt = False
    def encrypt(self, data: bytes) -> bytes:
        out = []
        if not self._sent_salt:
            out.append(self.salt)
            self._sent_salt = True
        for off in range(0, len(data), MAX_PAYLOAD):
            chunk = data[off:off + MAX_PAYLOAD]
            out.append(aead_encrypt(self.key, self.nonce.next(),
                                    struct.pack("!H", len(chunk))))
            out.append(aead_encrypt(self.key, self.nonce.next(), chunk))
        return b"".join(out)

class SSDecryptor:
    """Feed arbitrary wire fragments, get plaintext. Buffers partial chunks."""
    def __init__(self, password: str):
        self.password = password
        self.buf = bytearray()
        self._pos = 0  # consumed prefix, compacted lazily
        self.key = None
        self.nonce = _Nonce()
        self._want = None  # payload length awaiting, None = awaiting length
    @property
    def pending(self):
        return len(self.buf) - self._pos
    def feed(self, data: bytes) -> bytes:
        if data:
            if self._pos and self._pos == len(self.buf):
                self.buf.clear()
                self._pos = 0
            self.buf += data
        out = []
        if self.key is None:
            if self.pending < SALT_LEN:
                return b""
            salt = bytes(self.buf[self._pos:self._pos + SALT_LEN])
            self._pos += SALT_LEN
            self.key = _subkey(self.password, salt)
        while True:
            if self._want is None:
                if self.pending < 2 + TAG_LEN:
                    break
                raw = bytes(self.buf[self._pos:self._pos + 2 + TAG_LEN])
                self._pos += 2 + TAG_LEN
                ln = struct.unpack(
                    "!H", aead_decrypt(self.key, self.nonce.next(), raw))[0]
                if ln > MAX_PAYLOAD:
                    raise ValueError("SS chunk length too large")
                self._want = ln
            if self.pending < self._want + TAG_LEN:
                break
            raw = bytes(self.buf[self._pos:self._pos + self._want + TAG_LEN])
            self._pos += self._want + TAG_LEN
            out.append(aead_decrypt(self.key, self.nonce.next(), raw))
            self._want = None
        if self._pos > 65536:
            del self.buf[:self._pos]
            self._pos = 0
        return b"".join(out)
