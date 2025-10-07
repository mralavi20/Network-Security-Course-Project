import sys
import os
import unittest
import timeout_decorator

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "../src")))

from messenger import IPSecMessengerClient
from lib import generate_ecdsa, sign_with_ecdsa

def stringify_cert(cert):
    return str(cert)

class TestIPSecMessengerClient(unittest.TestCase):
    def setUp(self):
        self.ca     = generate_ecdsa()
        self.alice  = IPSecMessengerClient(self.ca["public"])
        self.bob    = IPSecMessengerClient(self.ca["public"])
        self.claire = IPSecMessengerClient(self.ca["public"])
        self.dave   = IPSecMessengerClient(self.ca["public"])
        
        self.alice_cert  = self.alice.generate_certificate("alice")
        self.bob_cert    = self.bob.generate_certificate("bob")

    @timeout_decorator.timeout(5)
    def test_01_import_certificate(self):
        bob_sig = sign_with_ecdsa(self.ca["private"], stringify_cert(self.bob_cert))
        
        self.alice.receive_certificate(self.bob_cert, bob_sig)
        print("\n1) Test passed: Alice successfully received Bob's certificate.")

    @timeout_decorator.timeout(5)
    def test_02_gen_encrypted_message(self):
        bob_sig = sign_with_ecdsa(self.ca["private"], stringify_cert(self.bob_cert))
        self.alice.receive_certificate(self.bob_cert, bob_sig)

        pkt = self.alice.send_via_simulated_ipsec("bob", b"Hello, Bob")
        self.assertIsInstance(pkt, bytes)
        self.assertGreaterEqual(len(pkt), 12 + 16)
        print("\n2) Test passed: Alice successfully sent a message.")

    @timeout_decorator.timeout(5)
    def test_03_receive_encrypted_message(self):
        a_sig = sign_with_ecdsa(self.ca["private"], stringify_cert(self.alice_cert))
        b_sig = sign_with_ecdsa(self.ca["private"], stringify_cert(self.bob_cert))

        self.alice.receive_certificate(self.bob_cert, b_sig)
        self.bob.receive_certificate(self.alice_cert, a_sig)

        msg = b"Hello, Bob"
        pkt = self.alice.send_via_simulated_ipsec("bob", msg)
        pt  = self.bob.receive_via_simulated_ipsec("alice", pkt)
        self.assertEqual(pt, msg)
        print("\n3) Test passed: Bob successfully decrypted message.")

    @timeout_decorator.timeout(5)
    def test_04_conversation(self):   
        a_sig = sign_with_ecdsa(self.ca["private"], stringify_cert(self.alice_cert))
        b_sig = sign_with_ecdsa(self.ca["private"], stringify_cert(self.bob_cert))
        self.alice.receive_certificate(self.bob_cert, b_sig)
        self.bob.receive_certificate(self.alice_cert, a_sig)

        m1 = b"Hello, Bob"
        p1 = self.alice.send_via_simulated_ipsec("bob", m1)
        self.assertEqual(self.bob.receive_via_simulated_ipsec("alice", p1), m1)
        
        m2 = b"Hello, Alice"
        p2 = self.bob.send_via_simulated_ipsec("alice", m2)
        self.assertEqual(self.alice.receive_via_simulated_ipsec("bob", p2), m2)
        
        m3 = b"Meet for lunch?"
        p3 = self.bob.send_via_simulated_ipsec("alice", m3)
        self.assertEqual(self.alice.receive_via_simulated_ipsec("bob", p3), m3)

        print("\n4) Test passed: Alice and Bob can have a conversation.")

    @timeout_decorator.timeout(5)
    def test_05_invalid_certificates_are_rejected(self):        
        b_sig    = sign_with_ecdsa(self.ca["private"], stringify_cert(self.bob_cert))
        fake_sig = sign_with_ecdsa(self.ca["private"], "not a real cert")

        self.alice.receive_certificate(self.bob_cert, b_sig)
        with self.assertRaises(ValueError) as ctx:
            self.alice.receive_certificate(self.bob_cert, fake_sig)
        self.assertEqual(str(ctx.exception), "Tampering detected!")
        print("\n5) Test passed: Invalid certificates are rejected.")

    @timeout_decorator.timeout(5)
    def test_06_message_replay_attack_detected(self):
        a_sig = sign_with_ecdsa(self.ca["private"], stringify_cert(self.alice_cert))
        b_sig = sign_with_ecdsa(self.ca["private"], stringify_cert(self.bob_cert))
        self.alice.receive_certificate(self.bob_cert, b_sig)
        self.bob.receive_certificate(self.alice_cert, a_sig)

        m   = b"Hello, Bob"
        pkt = self.alice.send_via_simulated_ipsec("bob", m)
        
        _ = self.bob.receive_via_simulated_ipsec("alice", pkt)
        
        with self.assertRaises(Exception):
            self.bob.receive_via_simulated_ipsec("alice", pkt)
        print("\n6) Test passed: Message replay attacks are detected.")

    @timeout_decorator.timeout(5)
    def test_07_alice_reject_messages_not_intended_recipient(self):
        claire_cert = self.claire.generate_certificate("claire")
        b_sig   = sign_with_ecdsa(self.ca["private"], stringify_cert(self.bob_cert))
        c_sig   = sign_with_ecdsa(self.ca["private"], stringify_cert(claire_cert))
        
        self.alice.receive_certificate(self.bob_cert, b_sig)
        self.alice.receive_certificate(claire_cert, c_sig)
        
        self.bob.receive_certificate(claire_cert, c_sig)

        m   = b"Hello, Claire"
        pkt = self.bob.send_via_simulated_ipsec("claire", m)
        
        with self.assertRaises(Exception):
            self.alice.receive_via_simulated_ipsec("bob", pkt)

        print("\n7) Test passed: Alice rejects messages not intended for her.")

    @timeout_decorator.timeout(5)
    def test_08_alice_send_bob_stream_messages_with_no_response(self):
        
        a_sig = sign_with_ecdsa(self.ca["private"], stringify_cert(self.alice_cert))
        b_sig = sign_with_ecdsa(self.ca["private"], stringify_cert(self.bob_cert))
        self.alice.receive_certificate(self.bob_cert, b_sig)
        self.bob.receive_certificate(self.alice_cert, a_sig)

        for msg in (
            b"Hello Bob",
            b"Hello Bob!",
            b"Are you even listening to me Bob?",
            b"BOB ARE YOU LISTENING TO ME??"
        ):
            pkt = self.alice.send_via_simulated_ipsec("bob", msg)
            self.assertEqual(self.bob.receive_via_simulated_ipsec("alice", pkt), msg)

        print("\n8) Test passed: Alice can send Bob several messages with no response.")

    @timeout_decorator.timeout(5)
    def test_09_alice_send_bob_stream_messages_with_infrequent_response(self):        
        a_sig = sign_with_ecdsa(self.ca["private"], stringify_cert(self.alice_cert))
        b_sig = sign_with_ecdsa(self.ca["private"], stringify_cert(self.bob_cert))
        self.alice.receive_certificate(self.bob_cert, b_sig)
        self.bob.receive_certificate(self.alice_cert, a_sig)

        for i in range(2):
            for j in range(4):
                msg = f"message {j}".encode()
                pkt = self.alice.send_via_simulated_ipsec("bob", msg)
                self.assertEqual(self.bob.receive_via_simulated_ipsec("alice", pkt), msg)
            
            reply = f"roger {i}".encode()
            pkt   = self.bob.send_via_simulated_ipsec("alice", reply)
            self.assertEqual(self.alice.receive_via_simulated_ipsec("bob", pkt), reply)

        print("\n9) Test passed: Alice can send Bob several messages with infrequent response.")

    @timeout_decorator.timeout(5)
    def test_10_alice_receive_multiple_certificates(self):        
        claire_cert = self.claire.generate_certificate("claire")
        a_sig       = sign_with_ecdsa(self.ca["private"], stringify_cert(self.alice_cert))
        b_sig       = sign_with_ecdsa(self.ca["private"], stringify_cert(self.bob_cert))
        c_sig       = sign_with_ecdsa(self.ca["private"], stringify_cert(claire_cert))

        self.alice.receive_certificate(self.bob_cert, b_sig)
        self.alice.receive_certificate(claire_cert, c_sig)
        
        print("\n10) Test passed: Alice can receive several certificates.")

    @timeout_decorator.timeout(5)
    def test_11_alice_send_messages_multiple_parties(self):        
        claire_cert = self.claire.generate_certificate("claire")
        a_sig       = sign_with_ecdsa(self.ca["private"], stringify_cert(self.alice_cert))
        b_sig       = sign_with_ecdsa(self.ca["private"], stringify_cert(self.bob_cert))
        c_sig       = sign_with_ecdsa(self.ca["private"], stringify_cert(claire_cert))

        self.alice.receive_certificate(self.bob_cert, b_sig)
        self.alice.receive_certificate(claire_cert, c_sig)
        self.bob.receive_certificate(self.alice_cert, a_sig)
        self.claire.receive_certificate(self.alice_cert, a_sig)

        for peer, msg in [("bob", b"Hello, Bob"), ("claire", b"Hello, Claire")]:
            pkt   = self.alice.send_via_simulated_ipsec(peer, msg)
            other = getattr(self, peer)
            self.assertEqual(other.receive_via_simulated_ipsec("alice", pkt), msg)

        print("\n11) Test passed: Alice can send messages to several people.")

    @timeout_decorator.timeout(5)
    def test_12_alice_receive_messages_multiple_parties(self):        
        claire_cert = self.claire.generate_certificate("claire")
        a_sig       = sign_with_ecdsa(self.ca["private"], stringify_cert(self.alice_cert))
        b_sig       = sign_with_ecdsa(self.ca["private"], stringify_cert(self.bob_cert))
        c_sig       = sign_with_ecdsa(self.ca["private"], stringify_cert(claire_cert))

        self.alice.receive_certificate(self.bob_cert, b_sig)
        self.alice.receive_certificate(claire_cert, c_sig)
        self.bob.receive_certificate(self.alice_cert, a_sig)
        self.claire.receive_certificate(self.alice_cert, a_sig)

        for peer, msg in [("bob", b"Hello, Alice"), ("claire", b"Hello, Alice")]:
            other = getattr(self, peer)
            pkt   = other.send_via_simulated_ipsec("alice", msg)
            self.assertEqual(self.alice.receive_via_simulated_ipsec(peer, pkt), msg)

        print("\n12) Test passed: Alice can receive messages from several people.")

    @timeout_decorator.timeout(5)
    def test_13_alice_initiate_convo_as_first_sender_and_receiver(self):       
        claire_cert = self.claire.generate_certificate("claire")
        a_sig       = sign_with_ecdsa(self.ca["private"], stringify_cert(self.alice_cert))
        b_sig       = sign_with_ecdsa(self.ca["private"], stringify_cert(self.bob_cert))
        c_sig       = sign_with_ecdsa(self.ca["private"], stringify_cert(claire_cert))

        self.alice.receive_certificate(self.bob_cert, b_sig)
        self.alice.receive_certificate(claire_cert, c_sig)
        self.bob.receive_certificate(self.alice_cert, a_sig)
        self.claire.receive_certificate(self.alice_cert, a_sig)
        
        m1 = b"Hello, Bob"
        p1 = self.alice.send_via_simulated_ipsec("bob", m1)
        self.assertEqual(self.bob.receive_via_simulated_ipsec("alice", p1), m1)
        
        m2 = b"Hello, Alice"
        p2 = self.claire.send_via_simulated_ipsec("alice", m2)
        self.assertEqual(self.alice.receive_via_simulated_ipsec("claire", p2), m2)

        print("\n13) Test passed: Alice can start and receive a convo.")

    @timeout_decorator.timeout(5)
    def test_14_alice_can_have_multiple_simultaneous_convos(self):        
        claire_cert = self.claire.generate_certificate("claire")
        dave_cert   = self.dave.generate_certificate("dave")
        a_sig       = sign_with_ecdsa(self.ca["private"], stringify_cert(self.alice_cert))
        b_sig       = sign_with_ecdsa(self.ca["private"], stringify_cert(self.bob_cert))
        c_sig       = sign_with_ecdsa(self.ca["private"], stringify_cert(claire_cert))
        d_sig       = sign_with_ecdsa(self.ca["private"], stringify_cert(dave_cert))

        for peer, cert, sig in [
            ("bob",    self.bob_cert,    b_sig),
            ("claire", claire_cert,      c_sig),
            ("dave",   dave_cert,        d_sig)
        ]:
            self.alice.receive_certificate(cert, sig)
            getattr(self, peer).receive_certificate(self.alice_cert, a_sig)
        
        for peer, msg in [("bob", b"Hello, Bob"), ("claire", b"Hello, Claire"), ("dave", b"Hello, Dave")]:
            p = self.alice.send_via_simulated_ipsec(peer, msg)
            other = getattr(self, peer)
            self.assertEqual(other.receive_via_simulated_ipsec("alice", p), msg)
        
        for peer, msg in [("bob", b"Hello, Alice"), ("claire", b"Hello, Alice"), ("dave", b"Hello, Alice")]:
            other = getattr(self, peer)
            p = other.send_via_simulated_ipsec("alice", msg)
            self.assertEqual(self.alice.receive_via_simulated_ipsec(peer, p), msg)
        
        for peer in ("bob", "claire", "dave"):
            other = getattr(self, peer)
            p = other.send_via_simulated_ipsec("alice", b"Meet for lunch?")
            self.assertEqual(self.alice.receive_via_simulated_ipsec(peer, p), b"Meet for lunch?")

        print("\n14) Test passed: Alice can have several simultaneous conversations.")

    @timeout_decorator.timeout(5)
    def test_15_handles_shuffled_messages_in_single_stream(self):        
        a_sig = sign_with_ecdsa(self.ca["private"], stringify_cert(self.alice_cert))
        b_sig = sign_with_ecdsa(self.ca["private"], stringify_cert(self.bob_cert))
        self.alice.receive_certificate(self.bob_cert, b_sig)
        self.bob.receive_certificate(self.alice_cert, a_sig)

        msgs = [b"message 1", b"message 2", b"message 3"]
        pkts = [self.alice.send_via_simulated_ipsec("bob", m) for m in msgs]
        
        for pkt in reversed(pkts):
            self.assertIn(self.bob.receive_via_simulated_ipsec("alice", pkt), msgs)

        print("\n15) Test passed: Bob can handle shuffled messages in a single stream.")

    @timeout_decorator.timeout(5)
    def test_16_handles_where_shuffling_occurs_around_DH_ratchet_steps(self):        
        a_sig = sign_with_ecdsa(self.ca["private"], stringify_cert(self.alice_cert))
        b_sig = sign_with_ecdsa(self.ca["private"], stringify_cert(self.bob_cert))
        self.alice.receive_certificate(self.bob_cert, b_sig)
        self.bob.receive_certificate(self.alice_cert, a_sig)
        
        p1 = self.alice.send_via_simulated_ipsec("bob", b"message 1")
        p2 = self.alice.send_via_simulated_ipsec("bob", b"message 2")
        
        self.assertEqual(self.bob.receive_via_simulated_ipsec("alice", p1), b"message 1")
        
        pr = self.bob.send_via_simulated_ipsec("alice", b"DH ratchet")
        self.assertEqual(self.alice.receive_via_simulated_ipsec("bob", pr), b"DH ratchet")
        
        p3 = self.alice.send_via_simulated_ipsec("bob", b"message 3")
        
        self.assertEqual(self.bob.receive_via_simulated_ipsec("alice", p2), b"message 2")
        self.assertEqual(self.bob.receive_via_simulated_ipsec("alice", p3), b"message 3")

        print("\n16) Test passed: Handles shuffling around DH-ratchet steps.")


if __name__ == "__main__":
    unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(TestIPSecMessengerClient)
    )
