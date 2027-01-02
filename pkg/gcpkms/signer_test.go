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
	ctx := t.Context()

	if got, want := s.WithContext(ctx).ctx, ctx; got != want {
		t.Errorf("expected %v to be %v", got, want)
	}
	if s.ctx != nil {
		t.Errorf("expected %v to be nil", s.ctx)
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

		sig, err := signer.Sign(nil, []byte(msg), nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := mldsa.Verify(signer.Public().(*mldsa.PublicKey), []byte(msg), sig, nil); err != nil {
			t.Error(err)
		}

		_, err = signer.Sign(nil, dig[:], crypto.SHA512)
		if want := "digest algorithm"; err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("expected %v to contain %q", err, want)
		}

		_, err = signer.Sign(nil, []byte(msg), &mldsa.Options{Context: "context"})
		if want := "context strings"; err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("expected %v to contain %q", err, want)
		}
	})
}
