###########################################################################
#                                                                         #
#   This Source Code Form is subject to the terms of the Mozilla Public   #
#   License, v. 2.0. If a copy of the MPL was not distributed with this   #
#   file, You can obtain one at https://mozilla.org/MPL/2.0/.             #
#                                                                         #
###########################################################################

#--------------------------------------------------------------------------

# _  __                 _              ____      _  _____ 
#| |/ /_ __ _   _ _ __ | |_ ___  _ __ |  _ \    / \|_   _|
#| ' /| '__| | | | '_ \| __/ _ \| '_ \| |_) |  / _ \ | |  
#| . \| |  | |_| | |_) | || (_) | | | |  _ <  / ___ \| |  
#|_|\_\_|   \__, | .__/ \__\___/|_| |_|_| \_\/_/   \_\_|  
#           |___/|_|                                      
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey,X25519PublicKey
from cryptography.hazmat.primitives import serialization
from typing import Any
from itertools import count
import socket
import time
import struct
import zstandard as zst
import hashlib
import threading
import traceback
class NoMessageError(Exception):
    def __init__(self):
        super().__init__("no message available")
class IncompleteMessageError(Exception):
    def __init__(self):
        super().__init__(
            f"message incomplete."
        )
class IncompleteHeaderError(Exception):
    def __init__(self):
        super().__init__(
            f"header incomplete."
        )
class InvalidHeaderError(Exception):
    def __init__(self, fmt: str, data: bytes, reason: str):
        super().__init__(
            f"invalid header: cannot unpack {len(data)} bytes with format '{fmt}': {reason}"
        )
        self.fmt = fmt
        self.data = data
        self.reason = reason
class IncompletePayloadError(Exception):
    def __init__(self):
        super().__init__(
            f"payload incomplete."
        )
def bhash(b:bytes | bytearray,size:int) -> bytes | bytearray:
    return hashlib.blake2b(b,digest_size=size).digest()
def send(sock:socket.socket,message:bytes | bytearray,fmt:str = ">I"):
    head = struct.pack(fmt,len(message))
    sock.sendall(head+message)
def send_ce(sock:socket.socket,cipher:ChaCha20Poly1305,message:bytes | bytearray,nonce:bytes | bytearray,aad_data:bytes| bytearray = b"",level:int = 3,fmt:str = ">I"):
    if (level <= 0) or (level > 22):
        level = 3
    data = cipher.encrypt(nonce,zst.compress(message,level),aad_data)
    send(sock,data,fmt)
def _r(sock:socket.socket,size:int,err:IncompleteHeaderError | IncompletePayloadError,sleep_time:int | float = 0.25,count:int | None = None) -> bytearray:
    pool = bytearray()
    if count: ec = 0
    while len(pool) < size:
        try:
            data = sock.recv(size - len(pool))
        except (TimeoutError,BlockingIOError):
            if count:
                ec += 1
                if ec == count:
                    if pool:
                        raise IncompleteMessageError
                    else:
                        raise NoMessageError
            time.sleep(sleep_time)
            continue
        else:
            if not data:
                raise err
            else:
                pool += data
    return pool
def recv(sock:socket.socket,head_len:int = 4,fmt:str = ">I",sleep_time = 0.25,count:int | None = None) -> bytearray:
    head = _r(sock,head_len,IncompleteHeaderError,sleep_time,count)
    try:
        body_len = struct.unpack(fmt,head)[0]
    except struct.error as e:
        raise InvalidHeaderError(fmt,head,str(e)) from e
    else:
        body = _r(sock,body_len,IncompletePayloadError,sleep_time,count)
    return body
def recv_ce(sock:socket.socket,cipher:ChaCha20Poly1305,nonce:bytearray | bytes,aad_data:bytes | bytearray = b"",head_len:int = 4,fmt:str = ">I",sleep_time = 0.25,count:int | None = None) -> bytearray:
    data = recv(sock,head_len,fmt,sleep_time,count)
    return zst.decompress(cipher.decrypt(nonce,data,aad_data))
def recv_thread(args:dict[str,Any] | dict,cli:dict[str,Any],lock:threading.Lock):
    while not cli["die"]:
        try:
            message = recv_ce(cli["sock"],cli["cipher"],cli["nonce"],cli["aad"],args["head_len"],args["fmt"],args["sleep_time"],args["retry_count"])
        except (InvalidHeaderError,InvalidTag,IncompletePayloadError,IncompleteHeaderError,ConnectionResetError,ConnectionAbortedError,BrokenPipeError):
            cli["die"] = True
        except (NoMessageError,IncompleteMessageError):
            time.sleep(args["sleep_time"])
            continue
        except Exception as e:
            print("".join(traceback.format_exception(e)))
        else:
            with lock:
                cli["messages"].append(message)
                cli["nonce"] = bhash(cli["nonce"],12)
def accept_thread(sock:socket.socket,priv_key:X25519PrivateKey,client_table:dict[int,dict[str,Any]] | dict,lock:threading.Lock,args:dict[str,Any],idg:count[int]):
    pub_key = priv_key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
    while True:
        while args["running"]:
            try:
                conn,addr = sock.accept()
            except (TimeoutError,BlockingIOError):
                time.sleep(args["sleep_time"])
            except Exception as e:
                print("".join(traceback.format_exception(e)))
            else:
                ok = False
                for _ in range(args["retry_count"]):
                    try:
                        send(conn,pub_key,args["fmt"])
                    except (ConnectionResetError,ConnectionAbortedError,BrokenPipeError):
                        break
                    except Exception as e:
                        print("".join(traceback.format_exception(e)))
                    else:
                        ok = True
                        break
                if ok:
                    conn.settimeout(args["timeout"])
                    try:
                        cli_pub = bytes(recv(conn,args["head_len"],args["fmt"],args["sleep_time"],args["retry_count"]))
                    except (IncompleteHeaderError,IncompletePayloadError,InvalidHeaderError,ConnectionAbortedError,ConnectionResetError,NoMessageError,IncompleteMessageError):
                        conn.close()
                        continue
                    else:
                        if len(cli_pub) == 32:
                            try:
                                share_key = priv_key.exchange(X25519PublicKey.from_public_bytes(cli_pub))
                            except Exception as e:
                                print("".join(traceback.format_exception(e)))
                                conn.close()
                                continue
                            else:
                                key,nonce,aad = bhash(share_key,32),bhash(share_key,12),bhash(share_key,64)
                                with lock:
                                    cid = next(idg)
                                    client_table[cid] = {"sock":conn,"addr":addr,"cipher":ChaCha20Poly1305(key),"nonce":nonce,"aad":aad,"id":cid,"messages":[],"die":False}
                                    client_table[cid]["thread"] = threading.Thread(target=recv_thread,args=(args,client_table[cid],lock))
                                    client_table[cid]["thread"].start()
                        else:
                            conn.close()
                            continue
                else:
                    conn.close()
                    continue
        else:
            time.sleep(args["sleep_time"])
def send_thread(queue:list[tuple[int,bytes | bytearray]],client_table:dict[int,dict[str,Any]] | dict,lock:threading.Lock,args:dict[str,Any]):
    while True:
        while args["running"]:
            while queue:
                try:
                    cid,message = queue.pop(0)
                except IndexError:
                    break
                except TypeError:
                    continue
                else:
                    with lock:
                        cli = client_table.get(cid)
                    if (cli) and (not cli["die"]):
                        sock,cipher,nonce,aad = cli["sock"],cli["cipher"],cli["nonce"],cli["aad"]
                        try:
                            send_ce(sock,cipher,message,nonce,aad,args["level"],args["fmt"])
                        except (ConnectionResetError,ConnectionAbortedError,BrokenPipeError):
                            try:
                                sock.close()
                                with lock:
                                    client_table.pop(cid,None)
                            except OSError:
                                pass
                        except (TimeoutError,BlockingIOError):
                            queue.append((cid,message))
                        except Exception as e:
                            print("".join(traceback.format_exception(e)))
                        else:
                            with lock:
                                try:
                                    client_table[cid]["nonce"] = bhash(client_table[cid]["nonce"],12)
                                except KeyError:
                                    pass
                    else:
                        with lock:
                            client_table.pop(cid,None)
            else:
                time.sleep(args["sleep_time"])
        else:
            time.sleep(args["sleep_time"])