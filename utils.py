from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey,X25519PublicKey
from cryptography.hazmat.primitives import serialization
from typing import Any,Literal
from itertools import count
import socket
import os
import struct
import zstandard as zst
import traceback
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
def send(sock:socket.socket,message:bytes | bytearray,fmt:str = ">I") -> tuple[Literal[True],None] | tuple[Literal[False],Exception]:
    try:
        head = struct.pack(fmt,len(message))
        sock.sendall(head+message)
        return True,None
    except Exception as e:
        return False,e
def send_ce(sock:socket.socket,cipher:ChaCha20Poly1305,message:bytes | bytearray,nonce:bytes | bytearray,level:int = 3,fmt:str = ">I",aad_data:bytes| bytearray = b"") -> tuple[Literal[True],None] | tuple[Literal[False],Exception]:
    try:
        data = cipher.encrypt(nonce,zst.compress(message,level),aad_data)
        ok,err = send(sock,data,fmt)
        return ok,err
    except Exception as e:
        return False,e
def recv(sock:socket.socket,head_len:int = 4,fmt:str = ">I") -> tuple[Literal[True],bytes | bytearray] | tuple[Literal[False],Exception]:
    try:
        if head_len <= 0:
            raise ValueError(f"Are you Louis XVI? The message header length you set is actually {head_len}! that's hilarious, HAHAHA!")
        else:
            head = bytearray()
            while len(head) < head_len:
                try:
                    data = sock.recv(head_len - len(head))
                except Exception:
                    print(traceback.format_exc()) #这里后面会将发生的错误都捕获并处理,下面那个也是
                    break
                else:
                    if not data:
                        raise IncompletePayloadError(head_len,len(head))
                    else:
                        head += data
            try:
                body_len = struct.unpack(fmt,head)[0]
            except Exception as e:
                raise InvalidHeaderError(fmt,head,str(e)) from e
            else:
                body = bytearray()
                while len(body) < body_len:
                    try:
                        data = sock.recv(body_len - len(body))
                    except Exception:
                        print(traceback.format_exc())
                        break
                    else:
                        if not data:
                            raise IncompletePayloadError(body_len,len(body))
                        else:
                            body += data
            return True,body
    except Exception as e:
        return False,e
def recv_ce(sock:socket.socket,cipher:ChaCha20Poly1305,nonce:bytes | bytearray,head_len:int = 4,fmt:str = ">I",aad_data:bytes| bytearray = b"") -> tuple[Literal[True],bytes | bytearray] | tuple[Literal[False],Exception]:
    ok,data = recv(sock,head_len,fmt)
    if ok:
        try:
            return ok,zst.decompress(cipher.decrypt(nonce,data,aad_data))
        except Exception as e:
            return False,e
    else:
        return ok,data