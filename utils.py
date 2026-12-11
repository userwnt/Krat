from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey,X25519PublicKey
from cryptography.hazmat.primitives import serialization
from typing import Any,Literal
from itertools import count
import socket
import time
import struct
import zstandard as zst
import hashlib
import errno as en
import sys
import threading
ids = count()
class IncompleteHeaderError(Exception):
    def __init__(self, expected: int, actual: int):
        super().__init__(
            f"header incomplete: expected {expected} bytes, got {actual}"
        )
        self.expected = expected
        self.actual = actual
class InvalidHeaderError(Exception):
    def __init__(self, fmt: str, data: bytes, reason: str):
        super().__init__(
            f"invalid header: cannot unpack {len(data)} bytes with format '{fmt}': {reason}"
        )
        self.fmt = fmt
        self.data = data
        self.reason = reason
class IncompletePayloadError(Exception):
    def __init__(self, expected: int, actual: int):
        super().__init__(
            f"payload incomplete: expected {expected} bytes, got {actual}"
        )
        self.expected = expected
        self.actual = actual
def blake2bhash(b:bytes | bytearray,size:int) -> bytes | bytearray:
    return hashlib.blake2b(b,digest_size=size).digest()
def send(sock:socket.socket,message:bytes | bytearray,fmt:str = ">I"):
    head = struct.pack(fmt,len(message))
    sock.sendall(head+message)
def send_ce(sock:socket.socket,cipher:ChaCha20Poly1305,message:bytes | bytearray,nonce:bytes | bytearray,aad_data:bytes| bytearray = b"",level:int = 3,fmt:str = ">I"):
    if (level <= 0) or (level > 22):
        level = 3
    data = cipher.encrypt(nonce,zst.compress(message,level),aad_data)
    send(sock,data,fmt)
def _r(sock:socket.socket,size:int,err:IncompleteHeaderError | IncompletePayloadError,sleep_time:int | float = 0.25) -> bytearray:
    pool = bytearray()
    while len(pool) < size:
        try:
            data = sock.recv(size - len(pool))
        except (TimeoutError,BlockingIOError):
            time.sleep(sleep_time)
            continue
        else:
            if not data:
                raise err(size,len(pool))
            else:
                pool += data
    return pool
def recv(sock:socket.socket,head_len:int = 4,fmt:str = ">I",sleep_time = 0.25) -> bytearray:
    head = _r(sock,head_len,IncompleteHeaderError,sleep_time)
    try:
        body_len = struct.unpack(fmt,head)[0]
    except struct.error as e:
        raise InvalidHeaderError(fmt,head,str(e)) from e
    else:
        body = _r(sock,body_len,IncompletePayloadError,sleep_time)
    return body
def recv_ce(sock:socket.socket,cipher:ChaCha20Poly1305,nonce:bytearray | bytes,aad_data:bytes | bytearray = b"",head_len:int = 4,fmt:str = ">I",sleep_time = 0.25) -> bytearray:
    data = recv(sock,head_len,fmt,sleep_time)
    return zst.decompress(cipher.decrypt(nonce,data,aad_data))