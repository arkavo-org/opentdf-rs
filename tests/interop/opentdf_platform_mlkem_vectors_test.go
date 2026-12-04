// Verifies the opentdf-rs ML-KEM-1024 `mlkem-wrapped` envelope against the
// OpenTDF platform's own ocrypto (github.com/opentdf/platform/lib/ocrypto
// v0.14.0, FromPrivatePEM(...).Decrypt).
//
// This file belongs to opentdf-rs. To check tests/data/mlkem_interop_vectors.json,
// copy it and the JSON into an empty module, `go mod init x && go get
// github.com/opentdf/platform/lib/ocrypto@v0.14.0`, and run `go test`.
// tests/mlkem_interop.rs checks the other direction from Rust.
package mlkeminterop

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/opentdf/platform/lib/ocrypto"
)

type vectors struct {
	DEKHex            string `json:"dek_hex"`
	GoPrivateKeyPEM   string `json:"go_private_key_pem"`
	RustWrappedKeyB64 string `json:"rust_wrapped_key_b64"`
	RustPublicKeyPEM  string `json:"rust_public_key_pem"`
}

func TestOpentdfRsMLKEMEnvelope(t *testing.T) {
	raw, err := os.ReadFile("mlkem_interop_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}

	dec, err := ocrypto.FromPrivatePEM(v.GoPrivateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	der, err := base64.StdEncoding.DecodeString(v.RustWrappedKeyB64)
	if err != nil {
		t.Fatal(err)
	}
	dek, err := dec.Decrypt(der)
	if err != nil {
		t.Fatalf("ocrypto could not unwrap the opentdf-rs envelope: %v", err)
	}
	if got := hex.EncodeToString(dek); got != v.DEKHex {
		t.Fatalf("DEK mismatch: got %s want %s", got, v.DEKHex)
	}

	// ocrypto accepts the opentdf-rs SubjectPublicKeyInfo as an ML-KEM-1024 key.
	enc, err := ocrypto.FromPublicPEM(v.RustPublicKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if enc.KeyType() != ocrypto.MLKEM1024Key {
		t.Fatalf("key type %s, want %s", enc.KeyType(), ocrypto.MLKEM1024Key)
	}
}
