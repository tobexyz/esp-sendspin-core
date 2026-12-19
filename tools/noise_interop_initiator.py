#!/usr/bin/env python3
"""Interoperability of the C++ Noise initiator with the `noiseprotocol` package (responder side).

usage: noise_interop_initiator.py <path of noise_initiator_cli>

Needs: pip install noiseprotocol cryptography"""
import os, subprocess, sys
from noise.connection import NoiseConnection, Keypair
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives import serialization

SUITE = os.environ.get('NOISE_SUITE', 'chacha')
NAME = b'Noise_KKpsk2_25519_AESGCM_SHA256' if SUITE == 'aes' else b'Noise_KKpsk2_25519_ChaChaPoly_SHA256'


def keypair():
    k = X25519PrivateKey.generate()
    priv = k.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    pub = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return priv, pub


class Cli:
    def __init__(self, path):
        self.p = subprocess.Popen([path], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def ask(self, line):
        self.p.stdin.write(line + '\n')
        self.p.stdin.flush()
        return self.p.stdout.readline().strip()

    def close(self):
        self.p.stdin.close()
        self.p.wait()


def run(path, psk, tamper=False, wrong_psk=None):
    server_priv, server_pub = keypair()  # the initiator: the Sendspin server
    client_priv, client_pub = keypair()  # the responder: the Sendspin client
    prologue = os.urandom(70)
    cli = Cli(path)
    try:
        reply = cli.ask('INIT %s %s %s' % (prologue.hex(), server_priv.hex(), client_pub.hex()))
        assert reply == 'PUB ' + server_pub.hex(), reply
        n = NoiseConnection.from_name(NAME)
        n.set_as_responder()
        n.set_psks(psk)
        n.set_prologue(prologue)
        n.set_keypair_from_private_bytes(Keypair.STATIC, client_priv)
        n.set_keypair_from_public_bytes(Keypair.REMOTE_STATIC, server_pub)
        n.start_handshake()
        payload1 = b'{"psk_id":"x","psk_category":"sn"}'
        reply = cli.ask('MSG1 %s %s' % (os.urandom(32).hex(), payload1.hex()))
        assert reply.startswith('MSG1 '), reply
        got = n.read_message(bytes.fromhex(reply[5:]))
        assert got == payload1, got
        payload2 = b'{}'
        m2 = bytearray(n.write_message(payload=payload2))
        if tamper:
            m2[40] ^= 1
        reply = cli.ask('MSG2 %s %s' % ((wrong_psk or psk).hex(), bytes(m2).hex()))
        if tamper or wrong_psk is not None:
            assert reply == 'ERROR', reply
            return
        assert reply == 'PAYLOAD ' + payload2.hex(), reply
        assert n.handshake_finished
        for size in (0, 1, 33, 1000, 60000):
            plain = os.urandom(size)
            ct = n.encrypt(plain)
            reply = cli.ask('T ' + ct.hex())
            assert reply.startswith('T '), reply
            back = n.decrypt(bytes.fromhex(reply[2:]))
            assert back == plain[::-1], 'transport mismatch at %d' % size
    finally:
        cli.close()


if __name__ == '__main__':
    cli_path = sys.argv[1]
    sentinel = __import__('hashlib').sha256(b'sendspin-sentinel-psk-v1').digest()
    for _ in range(5):
        run(cli_path, sentinel)
        run(cli_path, os.urandom(32))
    run(cli_path, sentinel, tamper=True)
    run(cli_path, sentinel, wrong_psk=os.urandom(32))
    print('noise initiator interop ok')
