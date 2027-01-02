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
	"context"
	"crypto"
	"crypto/mlkem"
	"fmt"
	"sync"

	kms "cloud.google.com/go/kms/apiv1"
	"cloud.google.com/go/kms/apiv1/kmspb"
)

var _ crypto.Decapsulator = (*Decapsulator)(nil)

// Decapsulator implements crypto.Decapsulator for Google Cloud KMS keys.
type Decapsulator struct {
	ctx     context.Context
	ctxLock sync.RWMutex

	client       *kms.KeyManagementClient
	keyID        string
	encapsulator crypto.Encapsulator
}

// NewDecapsulator creates a decapsulator for an ML-KEM-768 or ML-KEM-1024 key.
// The keyID must be in the format
// projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/v.
func NewDecapsulator(ctx context.Context, client *kms.KeyManagementClient, keyID string) (*Decapsulator, error) {
	if client == nil {
		return nil, fmt.Errorf("kms client cannot be nil")
	}

	pk, err := client.GetPublicKey(ctx, &kmspb.GetPublicKeyRequest{
		Name:            keyID,
		PublicKeyFormat: kmspb.PublicKey_NIST_PQC,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to fetch public key: %w", err)
	}

	var encapsulator crypto.Encapsulator
	switch pk.Algorithm {
	case kmspb.CryptoKeyVersion_ML_KEM_768:
		encapsulator, err = mlkem.NewEncapsulationKey768(pk.GetPublicKey().GetData())
	case kmspb.CryptoKeyVersion_ML_KEM_1024:
		encapsulator, err = mlkem.NewEncapsulationKey1024(pk.GetPublicKey().GetData())
	default:
		return nil, fmt.Errorf("unknown key encapsulation algorithm %s", pk.Algorithm.String())
	}
	if err != nil {
		return nil, fmt.Errorf("failed to parse public key: %w", err)
	}

	return &Decapsulator{
		client:       client,
		keyID:        keyID,
		encapsulator: encapsulator,
	}, nil
}

// WithContext adds the given context to the decapsulator. Normally this would
// be passed as the first argument to Decapsulate, but the current interface
// does not accept a context.
func (d *Decapsulator) WithContext(ctx context.Context) *Decapsulator {
	d.ctxLock.Lock()
	defer d.ctxLock.Unlock()

	d.ctx = ctx
	return d
}

// Encapsulator returns the public key. Encapsulating with it doesn't call KMS.
func (d *Decapsulator) Encapsulator() crypto.Encapsulator {
	return d.encapsulator
}

// Decapsulate calls KMS to get the shared key from the given ciphertext.
func (d *Decapsulator) Decapsulate(ciphertext []byte) ([]byte, error) {
	resp, err := d.client.Decapsulate(d.context(), &kmspb.DecapsulateRequest{
		Name:       d.keyID,
		Ciphertext: ciphertext,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to decapsulate ciphertext: %w", err)
	}
	return resp.SharedSecret, nil
}

// context returns the context for this decapsulator.
func (d *Decapsulator) context() context.Context {
	d.ctxLock.RLock()
	defer d.ctxLock.RUnlock()

	if d.ctx == nil {
		return context.Background()
	}
	return d.ctx
}
