// Copyright The Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package gcpkms

import (
	"bytes"
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/sha512"
	"strings"
	"testing"

	kms "cloud.google.com/go/kms/apiv1"
)

func TestNewSigner(t *testing.T) {
	t.Parallel()

	client, ctx := testClient(t)

	cases := []struct {
		name   string
		client *kms.KeyManagementClient
		ckv    string
		err    string
	}{
		{
			name:   "nil client",
			client: nil,
			ckv:    "",
			err:    "cannot be nil",
		},
		{
			name:   "bad key",
			client: client,
			ckv:    "nope nope nope",
			err:    "failed to fetch public key",
		},
		{
			name:   "ok",
			client: client,
			ckv:    testSignerKey,
		},
	}

	for _, tc := range cases {
		tc := tc

		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if _, err := NewSigner(ctx, tc.client, tc.ckv); err != nil {
				if tc.err != "" {
					if !strings.Contains(err.Error(), tc.err) {
						t.Errorf("expected %q to contain %q", err.Error(), tc.err)
					}
				} else {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestSigner_WithContext(t *testing.T) {
	t.Parallel()

	s := new(Signer)
	ctx := context.Background()
	s = s.WithContext(ctx)

	if ctx != s.ctx {
		t.Fatalf("expected %#v to be %#v", ctx, s.ctx)
	}
}

func TestSigner_Public(t *testing.T) {
	t.Parallel()

	client, ctx := testClient(t)
	signer, err := NewSigner(ctx, client, testSignerKey)
	if err != nil {
		t.Fatal(err)
	}

	if p := signer.Public(); p == nil {
		t.Errorf("expected public key")
	}
}

func TestSigner_Sign(t *testing.T) {
	t.Parallel()

	client, ctx := testClient(t)
	signer, err := NewSigner(ctx, client, testSignerKey)
	if err != nil {
		t.Fatal(err)
	}

	msg := "my message to sign"
	dig := sha512.Sum512([]byte(msg))

	sig, err := signer.Sign(nil, dig[:], nil)
	if err != nil {
		t.Fatal(err)
	}

	if len(sig) < 10 {
		t.Errorf("invalid signature: %s", sig)
	}

	t.Run("mldsa", func(t *testing.T) {
		t.Parallel()

		signer, err := NewSigner(ctx, client, testMLDSASignerKey)
		if err != nil {
			t.Fatal(err)
		}

		if got, want := signer.DigestAlgorithm(), crypto.Hash(0); got != want {
			t.Errorf("expected %d to be %d", got, want)
		}

		pub, ok := signer.Public().(*mldsa.PublicKey)
		if !ok {
			t.Fatalf("expected %T to be *mldsa.PublicKey", signer.Public())
		}

		// KMS rejects raw messages this large, so the test fails if Sign sends one.
		msg := bytes.Repeat([]byte("a"), 128*1024)
		opts := &mldsa.Options{
			Context: "my context",
		}

		sig, err := signer.Sign(nil, msg, opts)
		if err != nil {
			t.Fatal(err)
		}
		if err := mldsa.Verify(pub, msg, sig, opts); err != nil {
			t.Error(err)
		}
	})
}

func TestMLDSAMu(t *testing.T) {
	t.Parallel()

	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.PublicKey()

	cases := []struct {
		name    string
		msg     []byte
		opts    crypto.SignerOpts
		wantErr string
	}{
		{
			name: "nil_opts",
			msg:  []byte("my message"),
		},
		{
			name: "empty_message",
		},
		{
			name: "context",
			msg:  []byte("my message"),
			opts: &mldsa.Options{
				Context: "my context",
			},
		},
		{
			name: "context_too_long",
			msg:  []byte("my message"),
			opts: &mldsa.Options{
				Context: strings.Repeat("a", 256),
			},
			wantErr: "context length is 256",
		},
		{
			name:    "wrong_hash",
			msg:     make([]byte, crypto.SHA512.Size()),
			opts:    crypto.SHA512,
			wantErr: "digest algorithm is",
		},
		{
			name:    "precomputed_wrong_length",
			msg:     []byte("my message"),
			opts:    crypto.MLDSAMu,
			wantErr: "digest length is 10",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			mu, err := mldsaMu(pub, tc.msg, tc.opts)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("expected %v to contain %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}

			sig, err := priv.Sign(nil, mu, crypto.MLDSAMu)
			if err != nil {
				t.Fatal(err)
			}
			opts, _ := tc.opts.(*mldsa.Options)
			if err := mldsa.Verify(pub, tc.msg, sig, opts); err != nil {
				t.Error(err)
			}

			// mldsaMu must return a precomputed message representative unchanged.
			got, err := mldsaMu(pub, mu, crypto.MLDSAMu)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, mu) {
				t.Errorf("expected %x to be %x", got, mu)
			}
		})
	}
}
