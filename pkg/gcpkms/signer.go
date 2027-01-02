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
	"crypto/mldsa"
	"crypto/sha3"
	"fmt"
	"io"
	"sync"

	kms "cloud.google.com/go/kms/apiv1"
	"cloud.google.com/go/kms/apiv1/kmspb"
)

// Signer implements crypto.Signer.
var _ crypto.Signer = (*Signer)(nil)

// Signer implements crypto.Signer for Google Cloud KMS keys.
type Signer struct {
	ctx     context.Context
	ctxLock sync.RWMutex

	client    *kms.KeyManagementClient
	keyID     string
	publicKey crypto.PublicKey
	digestAlg crypto.Hash
}

// NewSigner creates a new signer. The keyID must be in the format
// projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/v.
func NewSigner(ctx context.Context, client *kms.KeyManagementClient, keyID string) (*Signer, error) {
	if client == nil {
		return nil, fmt.Errorf("kms client cannot be nil")
	}

	// Get the public key. The KMS API docs require a format for post-quantum keys.
	pk, err := client.GetPublicKey(ctx, &kmspb.GetPublicKeyRequest{
		Name:            keyID,
		PublicKeyFormat: kmspb.PublicKey_PEM,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to fetch public key: %w", err)
	}

	// Verify it's a key used for signing
	var digestAlg crypto.Hash
	switch pk.Algorithm {
	case kmspb.CryptoKeyVersion_RSA_SIGN_PSS_2048_SHA256,
		kmspb.CryptoKeyVersion_RSA_SIGN_PSS_3072_SHA256,
		kmspb.CryptoKeyVersion_RSA_SIGN_PSS_4096_SHA256,
		kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_2048_SHA256,
		kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_3072_SHA256,
		kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_4096_SHA256,
		kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256:
		digestAlg = crypto.SHA256
	case kmspb.CryptoKeyVersion_EC_SIGN_P384_SHA384:
		digestAlg = crypto.SHA384
	case kmspb.CryptoKeyVersion_RSA_SIGN_PSS_4096_SHA512,
		kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_4096_SHA512:
		digestAlg = crypto.SHA512
	case kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_44,
		kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65,
		kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_87,
		kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_44_EXTERNAL_MU,
		kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65_EXTERNAL_MU,
		kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_87_EXTERNAL_MU:
		digestAlg = crypto.Hash(0)
	default:
		return nil, fmt.Errorf("unknown signing algorithm %s", pk.Algorithm.String())
	}

	// Parse the public key
	publicKey, err := parsePublicKey(pk.GetPublicKey().GetData())
	if err != nil {
		return nil, fmt.Errorf("failed to parse public key: %w", err)
	}

	return &Signer{
		client:    client,
		keyID:     keyID,
		publicKey: publicKey,
		digestAlg: digestAlg,
	}, nil
}

// Public returns the public key for the signer.
func (s *Signer) Public() crypto.PublicKey {
	return s.publicKey
}

// DigestAlgorithm returns the hash algorithm for the digest, or 0 for ML-DSA
// keys, because Sign takes the full message for those keys.
func (s *Signer) DigestAlgorithm() crypto.Hash {
	return s.digestAlg
}

// WithContext adds the given context to the signer. Normally this would be
// passed as the first argument to Sign, but the current interface does not
// accept a context.
func (s *Signer) WithContext(ctx context.Context) *Signer {
	s.ctxLock.Lock()
	defer s.ctxLock.Unlock()

	s.ctx = ctx
	return s
}

// Sign signs the given digest. It doesn't read from the io.Reader. If opts is
// set, it must return the same hash as DigestAlgorithm.
//
// For ML-DSA keys, pass the full message instead of a digest. Use
// [mldsa.Options] to set a context string or [crypto.MLDSAMu] to pass a
// precomputed message representative.
func (s *Signer) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	ctx := s.context()

	dig, err := s.kmsDigest(digest, opts)
	if err != nil {
		return nil, err
	}

	// Sign the digest
	resp, err := s.client.AsymmetricSign(ctx, &kmspb.AsymmetricSignRequest{
		Name:   s.keyID,
		Digest: dig,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to sign: %w", err)
	}

	return resp.Signature, nil
}

// kmsDigest validates the input to Sign and converts it to a KMS digest.
func (s *Signer) kmsDigest(digest []byte, opts crypto.SignerOpts) (*kmspb.Digest, error) {
	if pub, ok := s.publicKey.(*mldsa.PublicKey); ok {
		mu, err := mldsaMu(pub, digest, opts)
		if err != nil {
			return nil, err
		}
		return &kmspb.Digest{Digest: &kmspb.Digest_ExternalMu{ExternalMu: mu}}, nil
	}

	// Make sure the opts and digest length are correct
	if opts != nil && opts.HashFunc() != s.digestAlg {
		return nil, fmt.Errorf("digest algorithm is %d, want %d", opts.HashFunc(), s.digestAlg)
	}
	if len(digest) != s.digestAlg.Size() {
		return nil, fmt.Errorf("digest length is %d, want %d", len(digest), s.digestAlg.Size())
	}

	// Set the correct digest based on the key's digest algorithm
	var dig *kmspb.Digest
	switch s.digestAlg {
	case crypto.SHA256:
		dig = &kmspb.Digest{Digest: &kmspb.Digest_Sha256{Sha256: digest}}
	case crypto.SHA384:
		dig = &kmspb.Digest{Digest: &kmspb.Digest_Sha384{Sha384: digest}}
	case crypto.SHA512:
		dig = &kmspb.Digest{Digest: &kmspb.Digest_Sha512{Sha512: digest}}
	}
	return dig, nil
}

// context returns the context for this signer or
func (s *Signer) context() context.Context {
	s.ctxLock.RLock()
	defer s.ctxLock.RUnlock()

	ctx := s.ctx
	if ctx == nil {
		ctx = context.Background()
	}

	return ctx
}

// mldsaMu computes the ML-DSA message representative using FIPS 204, algorithm
// 7. KMS limits the size of raw messages and has no field for a context string,
// but the message representative has a fixed size and includes the context.
func mldsaMu(pub *mldsa.PublicKey, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil {
		opts = &mldsa.Options{}
	}

	switch h := opts.HashFunc(); h {
	case crypto.Hash(0):
	case crypto.MLDSAMu:
		if got, want := len(message), h.Size(); got != want {
			return nil, fmt.Errorf("digest length is %d, want %d", got, want)
		}
		return message, nil
	default:
		return nil, fmt.Errorf("digest algorithm is %d, want 0 or %d", h, crypto.MLDSAMu)
	}

	var sigContext string
	if o, ok := opts.(*mldsa.Options); ok && o != nil {
		sigContext = o.Context
	}
	if got, limit := len(sigContext), 255; got > limit {
		return nil, fmt.Errorf("context length is %d, want at most %d", got, limit)
	}

	size := crypto.MLDSAMu.Size()
	h := sha3.NewSHAKE256()
	h.Write(sha3.SumSHAKE256(pub.Bytes(), size))
	h.Write([]byte{0, byte(len(sigContext))}) // 0 means the message isn't pre-hashed
	h.Write([]byte(sigContext))
	h.Write(message)

	mu := make([]byte, size)
	h.Read(mu)
	return mu, nil
}
