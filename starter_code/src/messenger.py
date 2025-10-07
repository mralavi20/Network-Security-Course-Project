import timeout_decorator
timeout_decorator.timeout = lambda *args, **kwargs: (lambda f: f)

import json
from typing import Dict, Tuple, Set
import socket

from lib import (
    gen_random_salt,
    generate_eg,
    compute_dh,
    verify_with_ecdsa,
    hkdf,
    kdf_ck,
    encrypt_with_gcm,
    decrypt_with_gcm,
    hmac_to_aes_key,
)

MAX_SKIP = 10

class MessengerClient:
    def __init__(self, cert_authority_public_key: bytes):
        self.ca_public_key = cert_authority_public_key
        self.certs:    Dict[str, bytes] = {}
        self.sessions: Dict[str, dict] = {}
        self._eg_priv = None
        self._eg_pub  = None

    def generate_certificate(self, username: str) -> dict:
        if self._eg_pub is None:
            kp = generate_eg()
            self._eg_priv = kp["private"]
            self._eg_pub  = kp["public"]
        
        certificate = {"username": username, "elgamal_pub": self._eg_pub.hex()}
        return certificate

    def receive_certificate(self, certificate: dict, signature: bytes) -> None:
        msg = str(certificate)
        if not verify_with_ecdsa(self.ca_public_key, msg, signature):
            raise ValueError("Tampering detected!")
        user = certificate.get("username")
        if not user:
            raise ValueError("Certificate missing username")
        self.certs[user] = bytes.fromhex(certificate["elgamal_pub"])

    def send_message(self,
                     name: str,
                     plaintext: str
                    ) -> Tuple[dict, Tuple[bytes, bytes]]:
        if name not in self.certs:
            raise ValueError("No certificate for peer")

        sess = self.sessions.get(name)
        if sess is None:
            shared = compute_dh(self._eg_priv, self.certs[name])
            ck_s, ck_r = hkdf(shared, b"salt", "root")
            sess = {"CKs": ck_s, "CKr": ck_r, "Ns": 0, "Nr": 0, "skipped": {}}
            self.sessions[name] = sess

        mk, next_ck_s = kdf_ck(sess["CKs"])
        sess["CKs"] = next_ck_s

        iv     = gen_random_salt(12)
        header = {"n": sess["Ns"], "iv": iv.hex()}
        ad     = json.dumps(header, separators=(",", ":"))
        ct, tag = encrypt_with_gcm(mk, plaintext, iv, ad)

        sess["Ns"] += 1

        ciphertext = (ct, tag)
        return header, ciphertext

    def receive_message(self,
                        name: str,
                        message: Tuple[dict, Tuple[bytes, bytes]]
                       ) -> str:
        if name not in self.certs:
            raise ValueError("Unknown peer")

        header, (ct, tag) = message
        iv = bytes.fromhex(header["iv"])
        n  = header["n"]

        sess = self.sessions.get(name)
        if sess is None:
            shared = compute_dh(self._eg_priv, self.certs[name])
            ck_s, ck_r = hkdf(shared, b"salt", "root")
            sess = {"CKs": ck_r, "CKr": ck_s, "Ns": 0, "Nr": 0, "skipped": {}}
            self.sessions[name] = sess

        if n < sess["Nr"]:
            raise Exception("Replay detected")

        while sess["Nr"] < n:
            mk_skip, next_ck_r = kdf_ck(sess["CKr"])
            sess["CKr"] = next_ck_r
            sess["skipped"][sess["Nr"]] = mk_skip
            sess["Nr"] += 1
            if len(sess["skipped"]) > MAX_SKIP:
                raise Exception("Too many skipped")

        if n in sess["skipped"]:
            mk = sess["skipped"].pop(n)
        else:
            mk, next_ck_r = kdf_ck(sess["CKr"])
            sess["CKr"] = next_ck_r

        ad        = json.dumps(header, separators=(",", ":"))
        plaintext = decrypt_with_gcm(mk, (ct, tag), iv, ad)
        sess["Nr"] += 1
        return plaintext

###################################
# Simulated IPsec Transport Layer #
###################################

STATIC_IPSEC_KEY = hmac_to_aes_key(b"session_psk", "ipsec")

class IPSecMessengerClient:
    def __init__(self, cert_authority_public_key: bytes):
        self.ca_public_key = cert_authority_public_key
        self.certs: Dict[str, bytes] = {}
        self._seen: Dict[str, Set[bytes]] = {}
        self._username = None
        self._eg_priv = None
        self._eg_pub  = None


    def generate_certificate(self, username: str) -> dict:
        if self._eg_pub is None:
            kp = generate_eg()
            self._eg_priv = kp["private"]
            self._eg_pub  = kp["public"]
        self._username = username
        return {"username": username, "elgamal_pub": self._eg_pub.hex()}

    def receive_certificate(self, certificate: dict, signature: bytes) -> None:
        msg = str(certificate)
        if not verify_with_ecdsa(self.ca_public_key, msg, signature):
            raise ValueError("Tampering detected!")
        user = certificate.get("username")
        if not user:
            raise ValueError("Certificate missing username")
        self.certs[user] = bytes.fromhex(certificate["elgamal_pub"])

    def send_via_simulated_ipsec(self, peer: str, plaintext: bytes) -> bytes:
        if peer not in self.certs:
            raise ValueError("No certificate for peer")
        if self._username is None:
            raise ValueError("Must generate_certificate() before sending")

        iv  = gen_random_salt(12)
        aad = peer
        ct, tag = encrypt_with_gcm(STATIC_IPSEC_KEY, plaintext, iv, aad)
        return iv + tag + ct

    def receive_via_simulated_ipsec(self, peer: str, packet: bytes) -> bytes:
        if peer not in self.certs:
            raise ValueError("Unknown peer")
        if len(packet) < 12 + 16:
            raise ValueError("Malformed packet")

        seen = self._seen.setdefault(peer, set())
        if packet in seen:
            raise Exception("Replay detected")
        seen.add(packet)

        iv, tag, ct = packet[:12], packet[12:28], packet[28:]
        aad = self._username

        return decrypt_with_gcm(
            STATIC_IPSEC_KEY,
            (ct, tag),
            iv,
            authenticated_data=aad,
            decode_bytes=False
        )


# def send_via_simulated_ipsec(dest_ip: str, dest_port: int, data: bytes):
#     iv = gen_random_salt(12)

#     ct, tag = encrypt_with_gcm(STATIC_IPSEC_KEY, data, iv)

#     packet = iv + tag + ct

#     sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
#     try:
#         sock.sendto(packet, (dest_ip, dest_port))
#     finally:
#         sock.close()


# def receive_via_simulated_ipsec(bind_ip: str, bind_port: int) -> bytes:
#     sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
#     sock.bind((bind_ip, bind_port))
#     try:
#         packet, _ = sock.recvfrom(65535)
#     finally:
#         sock.close()

#     if len(packet) < 12 + 16:
#         raise ValueError("Malformed packet")

#     iv, tag, ct = packet[:12], packet[12:28], packet[28:]

#     plaintext = decrypt_with_gcm(
#         STATIC_IPSEC_KEY,
#         (ct, tag),
#         iv,
#         authenticated_data="",
#         decode_bytes=False
#     )
#     return plaintext
