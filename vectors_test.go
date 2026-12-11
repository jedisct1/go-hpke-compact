package hpkecompact

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"testing"
)

type hexBytes []byte

func (h *hexBytes) UnmarshalText(text []byte) error {
	b, err := hex.DecodeString(string(text))
	*h = b
	return err
}

type testVector struct {
	Mode           Mode     `json:"mode"`
	KemID          KemID    `json:"kem_id"`
	KdfID          KdfID    `json:"kdf_id"`
	AeadID         AeadID   `json:"aead_id"`
	Info           hexBytes `json:"info"`
	IkmE           hexBytes `json:"ikmE"`
	IkmR           hexBytes `json:"ikmR"`
	IkmS           hexBytes `json:"ikmS"`
	SkRm           hexBytes `json:"skRm"`
	PkRm           hexBytes `json:"pkRm"`
	SkSm           hexBytes `json:"skSm"`
	PkSm           hexBytes `json:"pkSm"`
	Psk            hexBytes `json:"psk"`
	PskID          hexBytes `json:"psk_id"`
	Enc            hexBytes `json:"enc"`
	SharedSecret   hexBytes `json:"shared_secret"`
	BaseNonce      hexBytes `json:"base_nonce"`
	ExporterSecret hexBytes `json:"exporter_secret"`
	Encryptions    []struct {
		Aad hexBytes `json:"aad"`
		Ct  hexBytes `json:"ct"`
		Pt  hexBytes `json:"pt"`
	} `json:"encryptions"`
	Exports []struct {
		ExporterContext hexBytes `json:"exporter_context"`
		L               uint16   `json:"L"`
		ExportedValue   hexBytes `json:"exported_value"`
	} `json:"exports"`
}

// The RFC 9180 vectors for the X25519 suites, from https://github.com/cfrg/draft-irtf-cfrg-hpke at commit 5f503c564da00b0687b3de75f1dfbdfc4079ad31.
// Only the first 10 messages of each vector were kept.
func TestRFC9180Vectors(t *testing.T) {
	runTestVectors(t, "testdata/rfc9180.json", 16)
}

// The draft-ietf-hpke-pq-05 vectors for the suites we support, from https://github.com/hpkewg/hpke-pq at commit 11b5b9541e9976fc9ce25902011d20dacc089066.
func TestPostQuantumVectors(t *testing.T) {
	runTestVectors(t, "testdata/hpke-pq.json", len(postQuantumKems))
}

func runTestVectors(t *testing.T, path string, expectedCount int) {
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var vectors []testVector
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) != expectedCount {
		t.Fatalf("expected %d vectors in %s, got %d", expectedCount, path, len(vectors))
	}
	for _, v := range vectors {
		name := fmt.Sprintf("mode=%d/kem=%04x/kdf=%04x/aead=%04x", v.Mode, uint16(v.KemID), uint16(v.KdfID), uint16(v.AeadID))
		t.Run(name, v.run)
	}
}

func (v *testVector) run(t *testing.T) {
	suite, err := NewSuite(v.KemID, v.KdfID, v.AeadID)
	if err != nil {
		t.Fatal(err)
	}

	serverKp, err := suite.DeterministicKeyPair(v.IkmR)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(serverKp.SecretKey, v.SkRm) {
		t.Fatal("unexpected server secret key")
	}
	if !bytes.Equal(serverKp.PublicKey, v.PkRm) {
		t.Fatal("unexpected server public key")
	}

	var psk *Psk
	if v.Mode == ModePsk || v.Mode == ModeAuthPsk {
		psk = &Psk{Key: v.Psk, ID: v.PskID}
	}

	var clientCtx ClientContext
	var serverCtx ServerContext
	var sharedSecret, enc []byte
	switch v.Mode {
	case ModeBase, ModePsk:
		sharedSecret, _, err = suite.kem.deterministicEncap(v.PkRm, v.IkmE)
		if err != nil {
			t.Fatal(err)
		}
		clientCtx, enc, err = suite.NewClientDeterministicContext(v.PkRm, v.Info, psk, v.IkmE)
		if err != nil {
			t.Fatal(err)
		}
		serverCtx, err = suite.NewServerContext(enc, serverKp, v.Info, psk)
		if err != nil {
			t.Fatal(err)
		}
	case ModeAuth, ModeAuthPsk:
		clientKp, err := suite.DeterministicKeyPair(v.IkmS)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(clientKp.SecretKey, v.SkSm) {
			t.Fatal("unexpected client secret key")
		}
		if !bytes.Equal(clientKp.PublicKey, v.PkSm) {
			t.Fatal("unexpected client public key")
		}
		kem, err := suite.authKem()
		if err != nil {
			t.Fatal(err)
		}
		sharedSecret, _, err = kem.deterministicAuthEncap(v.PkRm, clientKp.SecretKey, v.IkmE)
		if err != nil {
			t.Fatal(err)
		}
		clientCtx, enc, err = suite.NewAuthenticatedClientDeterministicContext(clientKp, v.PkRm, v.Info, psk, v.IkmE)
		if err != nil {
			t.Fatal(err)
		}
		serverCtx, err = suite.NewAuthenticatedServerContext(v.PkSm, enc, serverKp, v.Info, psk)
		if err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatalf("unexpected mode %d", v.Mode)
	}

	if !bytes.Equal(sharedSecret, v.SharedSecret) {
		t.Fatal("unexpected shared secret")
	}
	if !bytes.Equal(enc, v.Enc) {
		t.Fatal("unexpected encapsulation")
	}
	if v.AeadID != AeadExportOnly && !bytes.Equal(clientCtx.inner.outboundState.baseNonce, v.BaseNonce) {
		t.Fatal("unexpected base nonce")
	}
	if !bytes.Equal(clientCtx.ExporterSecret(), v.ExporterSecret) {
		t.Fatal("unexpected client exporter secret")
	}
	if !bytes.Equal(serverCtx.ExporterSecret(), v.ExporterSecret) {
		t.Fatal("unexpected server exporter secret")
	}

	for i, e := range v.Encryptions {
		ct, err := clientCtx.EncryptToServer(e.Pt, e.Aad)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(ct, e.Ct) {
			t.Fatalf("unexpected ciphertext for message %d", i)
		}
		pt, err := serverCtx.DecryptFromClient(e.Ct, e.Aad)
		if err != nil {
			t.Fatalf("message %d: %v", i, err)
		}
		if !bytes.Equal(pt, e.Pt) {
			t.Fatalf("unexpected plaintext for message %d", i)
		}
	}
	for i, e := range v.Exports {
		for _, exported := range []func([]byte, uint16) ([]byte, error){clientCtx.Export, serverCtx.Export} {
			secret, err := exported(e.ExporterContext, e.L)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(secret, e.ExportedValue) {
				t.Fatalf("unexpected exported value %d", i)
			}
		}
	}
}
