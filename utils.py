from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey,X25519PublicKey
from cryptography.hazmat.primitives import serialization
from typing import Any,Literal
from itertools import count
import socket
import os
import struct
import zstandard as zst
ids = count()
class IncompleteHeaderError(Exception):
    def __init__(self, expected: int, actual: int):
        super().__init__(
            f"header incomplete: expected {expected} bytes, got {actual}"
        )
        self.expected = expected
        self.actual = actual
class IncompletePayloadError(Exception):
    def __init__(self, expected: int, actual: int):
        super().__init__(
            f"payload incomplete: expected {expected} bytes, got {actual}"
        )
        self.expected = expected
        self.actual = actual
def send(sock:socket.socket,message:bytes | bytearray,fmt:str = ">I") -> tuple[Literal[True],None] | tuple[Literal[False],Exception]:
    try:
        head = struct.pack(fmt,len(message))
        sock.sendall(head+message)
        return True,None
    except Exception as e:
        return False,e
def send_ce(sock:socket.socket,cipher:ChaCha20Poly1305,message:bytes | bytearray,nonce:bytes | bytearray,level:int = 3,fmt:str = ">I") -> tuple[Literal[True],None] | tuple[Literal[False],Exception]:
    try:
        data = cipher.encrypt(nonce,zst.compress(message,level))
        ok,err = send(sock,data,fmt)
        return ok,err
    except Exception as e:
        return False,e
def recv(sock:socket.socket,head_len:int = 4,fmt:str = ">I") -> tuple[Literal[True],bytes | bytearray] | tuple[Literal[False],Exception]:
    if head_len <= 0:
        return True,b""
    else:
        try:
            head = bytearray()
            while len(head) < head_len:
                data = sock.recv(head_len - len(head))
                if not data:
                    raise IncompleteHeaderError(head_len,len(head))
                else:
                    head += data
            body_len = struct.unpack(fmt,head)[0]
            if body_len <= 0:
                return True,b""
            else:
                
