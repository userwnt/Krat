from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey,X25519PublicKey
from cryptography.hazmat.primitives import serialization
from typing import Any,Literal
from itertools import count
import socket
import time
import struct
import zstandard as zst
import traceback
import hashlib
import errno as en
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
                except (TimeoutError,BlockingIOError) as e:
                    time.sleep(sleep_time)
                    continue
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
    while not args["stop"]:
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
                    r_ok,data = recv(conn,args["head_len"],args["fmt"],args["sleep_time"])
                    if r_ok:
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
                cli_key,cli_nonce,aad_data = blake2bhash(cli_priv,32),blake2bhash(cli_priv,12),blake2bhash(cli_priv,1024)
                cid = next(ids)
                client_table[cid] = {"sock":conn,"cipher":ChaCha20Poly1305(cli_key),"nonce":cli_nonce,"aad":aad_data,"addr":addr,"cid":cid}
                print(f"New client #{cid} has connected.")
        else:
            time.sleep(args["sleep_time"])
def send_thread(queue:list[list[int,bytes | bytearray]],client_table:dict[int,dict[str,Any]] | dict,args:dict[str,Any]):
    while not args["stop"]:
        while args["running"]:
            if queue:
                cid,message = queue.pop(0)
                cli = client_table.get(cid)
                if cli:
                    ok,err = send_ce(cli["sock"],cli["cipher"],message,cli["nonce"],args["level"],args["fmt"],cli["aad"])
                    if not ok:
                        if isinstance(err,TimeoutError,BlockingIOError):
                            queue.append([cid,message])
                        elif isinstance(err,(ConnectionAbortedError,ConnectionResetError,BrokenPipeError)):
                            cli["sock"].close()
                            client_table.pop(cid,None)
                            print(f"Dead client #{cid} has been kicked.")
                        elif isinstance(err,OSError):
                            cli["sock"].close()
                            client_table.pop(cid,None)
                            print(f"Dead client #{cid} has been kicked.")
                        else:
                            print("".join(traceback.format_exception(err)))
                            queue.append([cid,message])
                    else:
                        client_table[cid]["nonce"] = blake2bhash(client_table[cid]["nonce"],12)
            else:
                time.sleep(args["sleep_time"])
        time.sleep(args["sleep_time"])
def recv_thread(output_list:list,client_table:dict[int,dict[str,Any]] | dict,args:dict[str,Any]):
    while not args["stop"]:
        while args["running"]:
            if client_table:
                for c in client_table.values():
                    ok,data = recv_ce(c["sock"],c["cipher"],c["nonce"],args["head_len"],args["fmt"],c["aad"],args["sleep_time"])
                    if ok:
                        if data != b"":
                            output_list.append([c["cid"],data])
                        else:
                            c["sock"].close()
                            client_table.pop(c["cid"],None)
                            print(f"Dead client #{c["cid"]} has been kicked.")
                    else:
                        if isinstance(data,(TimeoutError,BlockingIOError)):
                            pass
                        elif isinstance(data,(ConnectionAbortedError,ConnectionResetError)):
                            c["sock"].close()
                            client_table.pop(c["cid"],None)
                            print(f"Dead client #{c["cid"]} has been kicked.")
                        elif isinstance(data,OSError):
                            c["sock"].close()
                            client_table.pop(c["cid"],None)
                            print(f"Dead client #{c["cid"]} has been kicked.")
                        else:
                            print("".join(traceback.format_exception(data)))
            else:
                time.sleep(args["sleep_time"])
        else:
            time.sleep(args["sleep_time"])