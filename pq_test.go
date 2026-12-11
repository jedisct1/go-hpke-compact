package hpkecompact

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"slices"
	"testing"
)

var (
	postQuantumKems = []KemID{KemMlKem768, KemMlKem768X25519}
	allKems         = []KemID{KemX25519HkdfSha256, KemMlKem768, KemMlKem768X25519}
)

// crypto/hpke is an independent implementation of the same specs, so we must be able to talk to it both ways.
func TestStdlibInterop(t *testing.T) {
	stdKems := map[KemID]hpke.KEM{
		KemX25519HkdfSha256: hpke.DHKEM(ecdh.X25519()),
		KemMlKem768:         hpke.MLKEM768(),
		KemMlKem768X25519:   hpke.MLKEM768X25519(),
	}
	kdf, aead := hpke.HKDFSHA256(), hpke.ChaCha20Poly1305()
	info, ad, message := []byte("info"), []byte("ad"), []byte("message")
	for kemID, stdKem := range stdKems {
		suite, serverKp := newTestSuite(t, kemID, AeadChaCha20Poly1305)
		stdSk, err := stdKem.NewPrivateKey(serverKp.SecretKey)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(stdSk.PublicKey().Bytes(), serverKp.PublicKey) {
			t.Fatalf("KEM %04x: crypto/hpke computed a different public key", kemID)
		}

		clientCtx, enc, err := suite.NewClientContext(serverKp.PublicKey, info, nil)
		if err != nil {
			t.Fatal(err)
		}
		ciphertext, err := clientCtx.EncryptToServer(message, ad)
		if err != nil {
			t.Fatal(err)
		}
		recipient, err := hpke.NewRecipient(enc, stdSk, kdf, aead, info)
		if err != nil {
			t.Fatal(err)
		}
		if decrypted, err := recipient.Open(ad, ciphertext); err != nil || !bytes.Equal(decrypted, message) {
			t.Fatalf("KEM %04x: crypto/hpke couldn't decrypt our message: %v", kemID, err)
		}

		enc, sender, err := hpke.NewSender(stdSk.PublicKey(), kdf, aead, info)
		if err != nil {
			t.Fatal(err)
		}
		ciphertext, err = sender.Seal(ad, message)
		if err != nil {
			t.Fatal(err)
		}
		serverCtx, err := suite.NewServerContext(enc, serverKp, info, nil)
		if err != nil {
			t.Fatal(err)
		}
		if decrypted, err := serverCtx.DecryptFromClient(ciphertext, ad); err != nil || !bytes.Equal(decrypted, message) {
			t.Fatalf("KEM %04x: couldn't decrypt a message from crypto/hpke: %v", kemID, err)
		}
	}
}

func TestPostQuantumAuthRejected(t *testing.T) {
	for _, kemID := range postQuantumKems {
		suite, kp, _, enc := newTestClient(t, kemID, AeadAes128Gcm)
		_, _, err1 := suite.NewAuthenticatedClientContext(kp, kp.PublicKey, nil, nil)
		_, _, err2 := suite.NewAuthenticatedClientDeterministicContext(kp, kp.PublicKey, nil, nil, nil)
		_, err3 := suite.NewAuthenticatedServerContext(kp.PublicKey, enc, kp, nil, nil)
		if err1 == nil || err2 == nil || err3 == nil {
			t.Errorf("KEM %04x allowed an authenticated mode", kemID)
		}
	}
}

func TestPostQuantumDeterministicSeedLength(t *testing.T) {
	seedLengths := map[KemID]int{KemMlKem768: 32, KemMlKem768X25519: 64}
	for kemID, seedLen := range seedLengths {
		suite, serverKp := newTestSuite(t, kemID, AeadAes128Gcm)
		for _, badLen := range []int{0, seedLen - 1, seedLen + 1} {
			if _, _, err := suite.NewClientDeterministicContext(serverKp.PublicKey, nil, nil, make([]byte, badLen)); err == nil {
				t.Errorf("KEM %04x accepted a %d-byte seed", kemID, badLen)
			}
		}
	}
}

func TestInvalidLengthsRejected(t *testing.T) {
	for _, kemID := range allKems {
		suite, serverKp, _, enc := newTestClient(t, kemID, AeadAes128Gcm)
		if _, _, err := suite.NewClientContext(serverKp.PublicKey[1:], nil, nil); err == nil {
			t.Errorf("KEM %04x accepted a truncated public key", kemID)
		}
		if _, err := suite.NewServerContext(enc[1:], serverKp, nil, nil); err == nil {
			t.Errorf("KEM %04x accepted a truncated encapsulation", kemID)
		}
		truncatedKp := KeyPair{PublicKey: serverKp.PublicKey, SecretKey: serverKp.SecretKey[1:]}
		if _, err := suite.NewServerContext(enc, truncatedKp, nil, nil); err == nil {
			t.Errorf("KEM %04x accepted a truncated secret key", kemID)
		}
	}
}

// HPKE requires rejecting low-order X25519 points, since they make the shared secret all zeros.
func TestLowOrderPointsRejected(t *testing.T) {
	lowOrderPoint := make([]byte, 32)
	withLowOrderPoint := func(b []byte) []byte {
		return slices.Concat(b[:len(b)-32], lowOrderPoint)
	}
	for _, kemID := range []KemID{KemX25519HkdfSha256, KemMlKem768X25519} {
		suite, serverKp, _, enc := newTestClient(t, kemID, AeadAes128Gcm)
		if _, _, err := suite.NewClientContext(withLowOrderPoint(serverKp.PublicKey), nil, nil); err == nil {
			t.Errorf("KEM %04x accepted a low-order public key", kemID)
		}
		if _, err := suite.NewServerContext(withLowOrderPoint(enc), serverKp, nil, nil); err == nil {
			t.Errorf("KEM %04x accepted a low-order encapsulation", kemID)
		}
	}

	suite, serverKp := newTestSuite(t, KemX25519HkdfSha256, AeadAes128Gcm)
	clientKp, err := suite.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	_, enc, err := suite.NewAuthenticatedClientContext(clientKp, serverKp.PublicKey, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := suite.NewAuthenticatedServerContext(lowOrderPoint, enc, serverKp, nil, nil); err == nil {
		t.Error("a low-order client public key was accepted")
	}
}

// ML-KEM doesn't reject a modified ciphertext, it quietly derives a different secret.
// So the server context still gets created, and the problem only shows up when decrypting.
func TestPostQuantumTamperedEncapsulation(t *testing.T) {
	type tampering struct {
		offset int
		mask   byte
	}
	tests := []struct {
		kemID      KemID
		tamperings []tampering
	}{
		{KemMlKem768, []tampering{{0, 0x01}, {1087, 0x01}}},
		// X25519 ignores the top bit, so the last one only checks that the combiner hashes the X25519 ciphertext.
		{KemMlKem768X25519, []tampering{{0, 0x01}, {1087, 0x01}, {1088, 0x01}, {1119, 0x80}}},
	}
	for _, test := range tests {
		suite, serverKp, clientCtx, enc := newTestClient(t, test.kemID, AeadAes128Gcm)
		ciphertext, err := clientCtx.EncryptToServer([]byte("message"), nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, tamper := range test.tamperings {
			tampered := bytes.Clone(enc)
			tampered[tamper.offset] ^= tamper.mask
			serverCtx, err := suite.NewServerContext(tampered, serverKp, nil, nil)
			if err != nil {
				t.Fatalf("KEM %04x: encapsulation modified at byte %d rejected: %v", test.kemID, tamper.offset, err)
			}
			if _, err := serverCtx.DecryptFromClient(ciphertext, nil); err == nil {
				t.Errorf("KEM %04x: a message was decrypted with an encapsulation modified at byte %d", test.kemID, tamper.offset)
			}
		}
	}
}
