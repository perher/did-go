/*
Copyright SecureKey Technologies Inc. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package key

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"time"

	"github.com/perher/did-go/doc/did"
	"github.com/perher/did-go/doc/fingerprint"
	vdrapi "github.com/perher/did-go/vdr/api"
)

const (
	schemaResV1                = "https://w3id.org/did-resolution/v1"
	schemaDIDV1                = "https://w3id.org/did/v1"
	ed25519VerificationKey2018 = "Ed25519VerificationKey2018"
	ed25519VerificationKey2020 = "Ed25519VerificationKey2020"
	jsonWebKey2020             = "JsonWebKey2020"
)

// Create new DID document for didDoc.
// Either didDoc must contain non-empty VerificationMethod[] or opts must contain KeyType value of keytype.KeyType to create
// a new key and a corresponding *VerificationMethod entry.
// The document has a keyAgreement entry only if opts contain an EncryptionKey.
//
//nolint:gocyclo
func (v *VDR) Create(didDoc *did.Doc, opts ...vdrapi.DIDMethodOption) (*did.DocResolution, error) {
	createDIDOpts := &vdrapi.DIDMethodOpts{Values: make(map[string]any)}
	// Apply options
	for _, opt := range opts {
		opt(createDIDOpts)
	}

	var (
		publicKey, keyAgr *did.VerificationMethod
		err               error
		didKey            string
		keyID             string
	)

	if len(didDoc.VerificationMethod) == 0 {
		return nil, errors.New("verification method is empty")
	}

	verificationMethodType := didDoc.VerificationMethod[0].Type

	switch verificationMethodType {
	case jsonWebKey2020:
		didKey, keyID, err = fingerprint.CreateDIDKeyByJwk(didDoc.VerificationMethod[0].JSONWebKey())
		if err != nil {
			return nil, err
		}
	case ed25519VerificationKey2018, ed25519VerificationKey2020:
		if err = checkEd25519KeySize(didDoc.VerificationMethod[0].Value); err != nil {
			return nil, err
		}

		didKey, keyID = fingerprint.CreateDIDKey(didDoc.VerificationMethod[0].Value)
	default:
		return nil, fmt.Errorf("not supported public key type: %s", verificationMethodType)
	}

	publicKey = did.NewVerificationMethodFromBytes(keyID, didDoc.VerificationMethod[0].Type, didKey,
		didDoc.VerificationMethod[0].Value)

	// retrieve encryption key as keyAgreement from opts if available.
	k := createDIDOpts.Values[EncryptionKey]
	if k != nil {
		var ok bool
		keyAgr, ok = k.(*did.VerificationMethod)

		if !ok {
			return nil, errors.New("encryptionKey not VerificationMethod")
		}
	}

	return &did.DocResolution{Context: []string{schemaResV1}, DIDDocument: createDoc(publicKey, keyAgr, didKey)}, nil
}

func createDoc(pubKey, keyAgreement *did.VerificationMethod, didKey string) *did.Doc {
	// Created/Updated time
	t := time.Now()

	kaVerification := make([]did.Verification, 0)

	if keyAgreement != nil {
		kaVerification = []did.Verification{*did.NewEmbeddedVerification(keyAgreement, did.KeyAgreement)}
	}

	return &did.Doc{
		Context:              []string{schemaDIDV1},
		ID:                   didKey,
		VerificationMethod:   []did.VerificationMethod{*pubKey},
		Authentication:       []did.Verification{*did.NewReferencedVerification(pubKey, did.Authentication)},
		AssertionMethod:      []did.Verification{*did.NewReferencedVerification(pubKey, did.AssertionMethod)},
		CapabilityDelegation: []did.Verification{*did.NewReferencedVerification(pubKey, did.CapabilityDelegation)},
		CapabilityInvocation: []did.Verification{*did.NewReferencedVerification(pubKey, did.CapabilityInvocation)},
		KeyAgreement:         kaVerification,
		Created:              &t,
		Updated:              &t,
	}
}

func checkEd25519KeySize(pubKey []byte) error {
	if len(pubKey) != ed25519.PublicKeySize {
		return fmt.Errorf("%d-byte Ed25519 public key size is invalid", len(pubKey))
	}

	return nil
}
