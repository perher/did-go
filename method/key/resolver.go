/*
Copyright SecureKey Technologies Inc. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package key

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"errors"
	"fmt"
	"regexp"

	"github.com/perher/did-go/doc/did"
	"github.com/perher/did-go/doc/fingerprint"
	"github.com/perher/did-go/doc/jwk/jwksupport"
	vdrapi "github.com/perher/did-go/vdr/api"
)

// Read expands did:key value to a DID document.
func (v *VDR) Read(didKey string, _ ...vdrapi.DIDMethodOption) (*did.DocResolution, error) {
	parsed, err := did.Parse(didKey)
	if err != nil {
		return nil, fmt.Errorf("pub:key vdr Read: failed to parse DID document: %w", err)
	}

	if parsed.Method != "key" {
		return nil, fmt.Errorf("vdr Read: invalid did:key method: %s", parsed.Method)
	}

	if !isValidMethodID(parsed.MethodSpecificID) {
		return nil, fmt.Errorf("vdr Read: invalid did:key method ID: %s", parsed.MethodSpecificID)
	}

	pubKeyBytes, code, err := fingerprint.PubKeyFromFingerprint(parsed.MethodSpecificID)
	if err != nil {
		return nil, fmt.Errorf("pub:key vdr Read: failed to get key fingerPrint: %w", err)
	}

	didDoc, err := createDIDDocFromPubKey(parsed.MethodSpecificID, code, pubKeyBytes)
	if err != nil {
		return nil, fmt.Errorf("creating did document from public key failed: %w", err)
	}

	return &did.DocResolution{Context: []string{schemaResV1}, DIDDocument: didDoc}, nil
}

func createDIDDocFromPubKey(kid string, code uint64, pubKeyBytes []byte) (*did.Doc, error) {
	switch code {
	case fingerprint.ED25519PubKeyMultiCodec:
		return createEd25519DIDDoc(kid, pubKeyBytes, ed25519VerificationKey2018)
	case fingerprint.P256PubKeyMultiCodec, fingerprint.P384PubKeyMultiCodec, fingerprint.P521PubKeyMultiCodec:
		return createJSONWebKey2020DIDDoc(kid, code, pubKeyBytes)
	}

	return nil, fmt.Errorf("unsupported key multicodec code [0x%x]", code)
}

func createJSONWebKey2020DIDDoc(kid string, code uint64, pubKeyBytes []byte) (*did.Doc, error) {
	didKey := fmt.Sprintf("did:key:%s", kid) //nolint:perfsprint

	keyID := fmt.Sprintf("%s#%s", didKey, kid)

	var curve elliptic.Curve

	switch code {
	case fingerprint.P256PubKeyMultiCodec:
		curve = elliptic.P256()
	case fingerprint.P384PubKeyMultiCodec:
		curve = elliptic.P384()
	case fingerprint.P521PubKeyMultiCodec:
		curve = elliptic.P521()
	default:
		return nil, fmt.Errorf("unsupported key multicodec code for JsonWebKey2020 [0x%x]", code)
	}

	x, y := elliptic.UnmarshalCompressed(curve, pubKeyBytes)
	if x == nil {
		return nil, errors.New("error unmarshalling key bytes")
	}

	publicKey := ecdsa.PublicKey{
		Curve: curve,
		X:     x,
		Y:     y,
	}

	j, err := jwksupport.JWKFromKey(&publicKey)
	if err != nil {
		return nil, fmt.Errorf("error creating JWK %w", err)
	}

	vm, err := did.NewVerificationMethodFromJWK(keyID, jsonWebKey2020, didKey, j)
	if err != nil {
		return nil, fmt.Errorf("error creating verification method %w", err)
	}

	didDoc := createDoc(vm, vm, didKey)

	return didDoc, nil
}

func createEd25519DIDDoc(kid string, pubKeyBytes []byte, verificationKeyType string) (*did.Doc, error) {
	didKey := fmt.Sprintf("did:key:%s", kid) //nolint:perfsprint

	if err := checkEd25519KeySize(pubKeyBytes); err != nil {
		return nil, fmt.Errorf("pub:key vdr Read: %w", err)
	}

	keyID := fmt.Sprintf("%s#%s", didKey, kid)
	publicKey := did.NewVerificationMethodFromBytes(keyID, verificationKeyType, didKey, pubKeyBytes)

	// An Ed25519 key can't be used for key agreement. Deriving an X25519 key from it is optional in the did:key
	// specification (enableEncryptionKeyDerivation) and not supported.
	return createDoc(publicKey, nil, didKey), nil
}

func isValidMethodID(id string) bool {
	r := regexp.MustCompile(`(z)([1-9a-km-zA-HJ-NP-Z]{46})`)
	return r.MatchString(id)
}
