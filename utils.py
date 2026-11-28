from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey,X25519PublicKey
from cryptography.hazmat.primitives import serialization
from typing import Any,Literal
from itertools import count
import socket
import time
import os
import secrets
import struct
import zstandard as zst
import traceback
import hashlib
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
def hash(b:bytes | bytearray,size:int) -> bytes | bytearray:
    return hashlib.blake2b(b,digest_size=size).digest()
def send(sock:socket.socket,message:bytes | bytearray,fmt:str = ">I") -> tuple[Literal[True],None] | tuple[Literal[False],Exception]:
    try:
        head = struct.pack(fmt,len(message))
        sock.sendall(head+message)
        return True,None
    except Exception as e:
        return False,e
def send_ce(sock:socket.socket,cipher:ChaCha20Poly1305,message:bytes | bytearray,nonce:bytes | bytearray,level:int = 3,fmt:str = ">I",aad_data:bytes| bytearray = b"") -> tuple[Literal[True],None] | tuple[Literal[False],Exception]:
    if (level <= 0) or (level > 22):
        level = 3
    try:
        data = cipher.encrypt(nonce,zst.compress(message,level),aad_data)
        ok,err = send(sock,data,fmt)
        return ok,err
    except Exception as e:
        return False,e
def recv(sock:socket.socket,head_len:int = 4,fmt:str = ">I",sleep_time:int | float = 0.25) -> tuple[Literal[True],bytes | bytearray] | tuple[Literal[False],Exception]:
    try:
        if head_len <= 0:
            raise ValueError(f"Are you Louis XVI? The message header length you set is actually {head_len}! that's hilarious, HAHAHA!")
        else:
            head = bytearray()
            while len(head) < head_len:
                try:
                    data = sock.recv(head_len - len(head))
                except (TimeoutError,BlockingIOError):
                    time.sleep(sleep_time)
                    continue
                except Exception:
                    print(traceback.format_exc())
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
                    except (TimeoutError,BlockingIOError):
                        time.sleep(sleep_time)
                        continue
                    except Exception:
                        print(traceback.format_exc())
                    else:
                        if not data:
                            raise IncompletePayloadError(body_len,len(body))
                        else:
                            body += data
            return True,body
    except Exception as e:
        return False,e
def recv_ce(sock:socket.socket,cipher:ChaCha20Poly1305,nonce:bytes | bytearray,head_len:int = 4,fmt:str = ">I",aad_data:bytes| bytearray = b"",sleep_time:int | float = 0.25) -> tuple[Literal[True],bytes | bytearray] | tuple[Literal[False],Exception]:
    ok,data = recv(sock,head_len,fmt,sleep_time)
    if ok:
        try:
            return ok,zst.decompress(cipher.decrypt(nonce,data,aad_data))
        except Exception as e:
            return False,e
    else:
        return ok,data
def accept_thread(sock:socket.socket,priv_key:X25519PrivateKey,client_table:dict[int,dict[str,Any]] | dict,args:dict[str,Any]):
    server_pub = priv_key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
    while True:
        while args["running"]:
            try:
                conn,addr = sock.accept()
            except (BlockingIOError,TimeoutError):
                time.sleep(args["sleep_time"])
                continue
            except Exception:
                print(traceback.format_exc())
                continue
            else:
                conn.settimeout(args["timeout"])
                s_ok,_ = send(conn,server_pub,args["fmt"])
                if s_ok:
                    r_ok,data = recv(conn,args["head_len"],args["fmt"])
                    if r_ok:
                        if len(data) != 32:
                            continue
                        else:
                            if len(data) != 32:
                                conn.close()
                                continue
                            else:
                                cli_pub = X25519PublicKey.from_public_bytes(data)
                                cli_priv = priv_key.exchange(cli_pub)
                    else:
                        conn.close()
                        continue
                else:
                    conn.close()
                    continue
                cli_key,cli_nonce,aad_data = hash(cli_priv,32),hash(cli_priv,12),os.urandom(secrets.randbelow(1025))
                client_table[next(ids)] = {"sock":conn,"key":cli_key,"nonce":cli_nonce,"aad":aad_data,"addr":addr}