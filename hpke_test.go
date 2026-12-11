package hpkecompact

import (
	"bytes"
	"testing"

	"github.com/powerman/check"
)

func TestMain(m *testing.M) {
	check.TestMain(m)
}

func TestExchange(t *testing.T) {
	psk := &Psk{ID: []byte("PSK ID"), Key: []byte("PSK key")}
	tests := []struct {
		kemID KemID
		auth  bool
		psk   *Psk
	}{
		{KemX25519HkdfSha256, false, nil},
		{KemX25519HkdfSha256, false, psk},
		{KemX25519HkdfSha256, true, nil},
		{KemX25519HkdfSha256, true, psk},
		{KemMlKem768, false, nil},
		{KemMlKem768, false, psk},
		{KemMlKem768X25519, false, nil},
		{KemMlKem768X25519, false, psk},
	}
	for _, test := range tests {
		suite, serverKp := newTestSuite(t, test.kemID, AeadAes128Gcm)
		clientKp, err := suite.GenerateKeyPair()
		if err != nil {
			t.Fatal(err)
		}

		var clientCtx ClientContext
		var serverCtx ServerContext
		var enc []byte
		if test.auth {
			clientCtx, enc, err = suite.NewAuthenticatedClientContext(clientKp, serverKp.PublicKey, []byte("info"), test.psk)
			if err != nil {
				t.Fatal(err)
			}
			serverCtx, err = suite.NewAuthenticatedServerContext(clientKp.PublicKey, enc, serverKp, []byte("info"), test.psk)
		} else {
			clientCtx, enc, err = suite.NewClientContext(serverKp.PublicKey, []byte("info"), test.psk)
			if err != nil {
				t.Fatal(err)
			}
			serverCtx, err = suite.NewServerContext(enc, serverKp, []byte("info"), test.psk)
		}
		if err != nil {
			t.Fatal(err)
		}

		assertRoundTrip(t, clientCtx.EncryptToServer, serverCtx.DecryptFromClient)
		assertRoundTrip(t, serverCtx.EncryptToClient, clientCtx.DecryptFromServer)
	}
}

func assertRoundTrip(t *testing.T, encrypt, decrypt func(data []byte, ad []byte) ([]byte, error)) {
	t.Helper()
	ciphertext, err := encrypt([]byte("message"), []byte("ad"))
	if err != nil {
		t.Fatal(err)
	}
	decrypted, err := decrypt(ciphertext, []byte("ad"))
	if err != nil {
		t.Fatal(err)
	}
	if string(decrypted) != "message" {
		t.Fatal("unexpected decryption result")
	}
}

func newTestSuite(t *testing.T, kemID KemID, aeadID AeadID) (*Suite, KeyPair) {
	t.Helper()
	suite, err := NewSuite(kemID, KdfHkdfSha256, aeadID)
	if err != nil {
		t.Fatal(err)
	}
	serverKp, err := suite.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return suite, serverKp
}

func newTestClient(t *testing.T, kemID KemID, aeadID AeadID) (*Suite, KeyPair, ClientContext, []byte) {
	t.Helper()
	suite, serverKp := newTestSuite(t, kemID, aeadID)
	clientCtx, enc, err := suite.NewClientContext(serverKp.PublicKey, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return suite, serverKp, clientCtx, enc
}

func newTestContexts(t *testing.T, aeadID AeadID) (ClientContext, ServerContext) {
	t.Helper()
	suite, serverKp, clientCtx, enc := newTestClient(t, KemX25519HkdfSha256, aeadID)
	serverCtx, err := suite.NewServerContext(enc, serverKp, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return clientCtx, serverCtx
}

func TestEmptyPskRejected(t *testing.T) {
	suite, serverKp := newTestSuite(t, KemX25519HkdfSha256, AeadAes128Gcm)
	if _, _, err := suite.NewClientDeterministicContext(serverKp.PublicKey, nil, &Psk{}, nil); err == nil {
		t.Fatal("empty PSK and PSK ID were accepted")
	}
}

func TestFailedDecryptionDoesNotConsumeNonce(t *testing.T) {
	clientCtx, serverCtx := newTestContexts(t, AeadAes128Gcm)
	ciphertext, err := clientCtx.EncryptToServer([]byte("message"), nil)
	if err != nil {
		t.Fatal(err)
	}
	invalidCiphertext := bytes.Clone(ciphertext)
	invalidCiphertext[len(invalidCiphertext)-1] ^= 1
	if _, err := serverCtx.DecryptFromClient(invalidCiphertext, nil); err == nil {
		t.Fatal("invalid ciphertext was accepted")
	}
	if _, err := serverCtx.DecryptFromClient(ciphertext, nil); err != nil {
		t.Fatalf("valid ciphertext rejected after a failed decryption: %v", err)
	}
}

func TestMessageLimitRejected(t *testing.T) {
	_, _, clientCtx, _ := newTestClient(t, KemX25519HkdfSha256, AeadAes128Gcm)
	counter := clientCtx.inner.outboundState.counter
	for i := range counter {
		counter[i] = 0xff
	}
	counter[len(counter)-1] = 0xfe
	if _, err := clientCtx.EncryptToServer(nil, nil); err != nil {
		t.Fatalf("message before sequence number limit rejected: %v", err)
	}
	if _, err := clientCtx.EncryptToServer(nil, nil); err == nil {
		t.Fatal("message accepted after sequence number limit")
	}

	// The counter must not move, because wrapping it back to zero would reuse every nonce.
	if bytes.Count(counter, []byte{0xff}) != len(counter) {
		t.Fatalf("the counter moved past the sequence number limit: %x", counter)
	}
}

func TestRawCipherRejectsWrongKeySize(t *testing.T) {
	tests := []struct {
		aeadID AeadID
		keyLen int
	}{
		{AeadAes128Gcm, 32},
		{AeadAes256Gcm, 16},
		{AeadChaCha20Poly1305, 16},
	}
	for _, test := range tests {
		suite, err := NewSuite(KemX25519HkdfSha256, KdfHkdfSha256, test.aeadID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := suite.NewRawCipher(make([]byte, test.keyLen)); err == nil {
			t.Errorf("AEAD %d accepted a %d-byte key", test.aeadID, test.keyLen)
		}
		if _, err := suite.NewRawCipher(make([]byte, suite.KeyBytes)); err != nil {
			t.Errorf("AEAD %d rejected its configured key size: %v", test.aeadID, err)
		}
	}
}

// The constructor gets an encapsulation with spare capacity behind it, and must not write past its end.
func assertEncapNotModified(t *testing.T, enc []byte, newContext func(enc []byte) error) {
	t.Helper()
	const padding = 0xa5
	backing := bytes.Repeat([]byte{padding}, len(enc)*2)
	copy(backing, enc)
	if err := newContext(backing[:len(enc)]); err != nil {
		t.Fatal(err)
	}
	for i, b := range backing[len(enc):] {
		if b != padding {
			t.Fatalf("the context modified byte %d past the encapsulation", i)
		}
	}
}

func TestServerContextDoesNotModifyEncapsulationBackingArray(t *testing.T) {
	for _, kemID := range allKems {
		suite, serverKp, _, enc := newTestClient(t, kemID, AeadAes128Gcm)
		assertEncapNotModified(t, enc, func(enc []byte) error {
			_, err := suite.NewServerContext(enc, serverKp, nil, nil)
			return err
		})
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
	assertEncapNotModified(t, enc, func(enc []byte) error {
		_, err := suite.NewAuthenticatedServerContext(clientKp.PublicKey, enc, serverKp, nil, nil)
		return err
	})
}

func TestDeterministicContextWithEmptySeed(t *testing.T) {
	suite, serverKp := newTestSuite(t, KemX25519HkdfSha256, AeadAes128Gcm)
	wantEphemeralKp, err := suite.DeterministicKeyPair(nil)
	if err != nil {
		t.Fatal(err)
	}
	_, enc, err := suite.NewClientDeterministicContext(serverKp.PublicKey, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(enc, wantEphemeralKp.PublicKey) {
		t.Fatal("empty seed produced a random context")
	}
}

func TestExportOnlyEncryptionRejected(t *testing.T) {
	clientCtx, serverCtx := newTestContexts(t, AeadExportOnly)
	if _, err := clientCtx.EncryptToServer(nil, nil); err == nil {
		t.Fatal("export-only client context allowed encryption")
	}
	if _, err := serverCtx.DecryptFromClient(nil, nil); err == nil {
		t.Fatal("export-only server context allowed decryption")
	}
	if _, err := serverCtx.EncryptToClient(nil, nil); err == nil {
		t.Fatal("export-only server context allowed encryption")
	}
	if _, err := clientCtx.DecryptFromServer(nil, nil); err == nil {
		t.Fatal("export-only client context allowed decryption")
	}
}
