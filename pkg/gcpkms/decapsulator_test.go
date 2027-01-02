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
	"strings"
	"testing"

	kms "cloud.google.com/go/kms/apiv1"
)

func TestNewDecapsulator(t *testing.T) {
	t.Parallel()

	client, ctx := testClient(t)

	cases := []struct {
		name    string
		client  *kms.KeyManagementClient
		keyID   string
		wantErr string
	}{
		{
			name:    "nil_client",
			wantErr: "cannot be nil",
		},
		{
			name:    "bad_key",
			client:  client,
			keyID:   "nope nope nope",
			wantErr: "failed to fetch public key",
		},
		{
			name:    "signing_key",
			client:  client,
			keyID:   testMLDSASignerKey,
			wantErr: "unknown key encapsulation algorithm",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, err := NewDecapsulator(ctx, tc.client, tc.keyID)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("expected %v to contain %q", err, tc.wantErr)
			}
		})
	}
}

func TestDecapsulator_WithContext(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	d := new(Decapsulator)

	if got, want := d.WithContext(ctx).ctx, ctx; got != want {
		t.Errorf("expected %v to be %v", got, want)
	}
	if d.ctx != nil {
		t.Errorf("expected %v to be nil", d.ctx)
	}
}

func TestDecapsulator_Decapsulate(t *testing.T) {
	t.Parallel()

	client, ctx := testClient(t)
	decapsulator, err := NewDecapsulator(ctx, client, testDecapsulatorKey)
	if err != nil {
		t.Fatal(err)
	}

	want, ciphertext := decapsulator.Encapsulator().Encapsulate()

	got, err := decapsulator.Decapsulate(ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("expected %x to be %x", got, want)
	}
}
