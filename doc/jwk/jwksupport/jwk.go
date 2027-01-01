/*
Copyright SecureKey Technologies Inc. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package jwksupport

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/go-jose/go-jose/v4"

	"github.com/perher/did-go/doc/jwk"
	"github.com/perher/did-go/doc/keytype"
)

const (
	okpKty    = "OKP"
	x25519Crv = "X25519"
)

// JWKFromKey creates a JWK from an opaque key struct.
// It's e.g. *ecdsa.PublicKey, *ecdsa.PrivateKey or ed25519.VerificationMethod.
func JWKFromKey(opaqueKey any) (*jwk.JWK, error) {
	key := &jwk.JWK{
		JSONWebKey: jose.JSONWebKey{
			Key: opaqueKey,
		},
	}

	// marshal/unmarshal to get all JWK's fields other than Key filled.
	keyBytes, err := key.MarshalJSON()
	if err != nil {
		return nil, fmt.Errorf("create JWK: %w", err)
	}

	err = key.UnmarshalJSON(keyBytes)
	if err != nil {
		return nil, fmt.Errorf("create JWK: %w", err)
	}

	return key, nil
}

// PubKeyBytesToKey creates an opaque key struct from the given public key bytes.
// It's e.g. *ecdsa.PublicKey, *ecdsa.PrivateKey or ed25519.VerificationMethod.
func PubKeyBytesToKey(bytes []byte, keyType keytype.KeyType) (any, error) { // nolint:gocyclo,funlen
	switch keyType {
	case keytype.ED25519:
		return ed25519.PublicKey(bytes), nil
	case keytype.X25519ECDHKW:
		return bytes, nil
	case keytype.ECDSAP256IEEEP1363, keytype.ECDSAP384IEEEP1363, keytype.ECDSAP521IEEEP1363:
		crv := getECDSACurve(keyType)
		x, y := elliptic.Unmarshal(crv, bytes) //nolint:staticcheck // no drop-in replacement: crypto/ecdh lacks secp256k1 and errors where this panics

		return &ecdsa.PublicKey{
			Curve: crv,
			X:     x,
			Y:     y,
		}, nil
	case keytype.ECDSASecp256k1IEEEP1363:
		pubKey, err := btcec.ParsePubKey(bytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse ecdsa secp 256k1 in IEEEP1363 format: %w", err)
		}

		return pubKey.ToECDSA(), nil

	case keytype.ECDSAP256DER, keytype.ECDSAP384DER, keytype.ECDSAP521DER:
		pubKey, err := x509.ParsePKIXPublicKey(bytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse ecdsa key in DER format: %w", err)
		}

		ecKey, ok := pubKey.(*ecdsa.PublicKey)
		if !ok {
			return nil, errors.New("invalid EC key")
		}

		return ecKey, nil
	case keytype.RSARS256, keytype.RSAPS256:
		pubKeyRsa, err := x509.ParsePKIXPublicKey(bytes)
		if err != nil {
			return nil, errors.New("rsa: invalid public key")
		}

		return pubKeyRsa, nil
	case keytype.ECDSASecp256k1DER:
		return parseSecp256k1DER(bytes)
	default:
		return nil, fmt.Errorf("invalid key type: %s", keyType)
	}
}

// JWKFromX25519Key is similar to JWKFromKey but is specific to X25519 keys when using a public key as raw []byte.
// This builder function presets the curve and key type in the JWK.
// Using JWKFromKey for X25519 raw keys will not have these fields set and will not provide the right JWK output.
func JWKFromX25519Key(pubKey []byte) (*jwk.JWK, error) {
	key := &jwk.JWK{
		JSONWebKey: jose.JSONWebKey{
			Key: pubKey,
		},
		Crv: x25519Crv,
		Kty: okpKty,
	}

	// marshal/unmarshal to get all JWK's fields other than Key filled.
	keyBytes, err := key.MarshalJSON()
	if err != nil {
		return nil, fmt.Errorf("create JWK: %w", err)
	}

	err = key.UnmarshalJSON(keyBytes)
	if err != nil {
		return nil, fmt.Errorf("create JWK: %w", err)
	}

	return key, nil
}

// PubKeyBytesToJWK converts marshalled bytes of keyType into JWK.
func PubKeyBytesToJWK(bytes []byte, keyType keytype.KeyType) (*jwk.JWK, error) {
	switch keyType {
	case keytype.ED25519:
		return &jwk.JWK{
			JSONWebKey: jose.JSONWebKey{
				Key: ed25519.PublicKey(bytes),
			},
			Kty: "OKP",
			Crv: "Ed25519",
		}, nil
	case keytype.X25519ECDHKW:
		return JWKFromX25519Key(bytes)
	case keytype.ECDSASecp256k1IEEEP1363, keytype.ECDSASecp256k1DER,
		keytype.ECDSAP256IEEEP1363, keytype.ECDSAP384IEEEP1363, keytype.ECDSAP521IEEEP1363,
		keytype.ECDSAP256DER, keytype.ECDSAP384DER, keytype.ECDSAP521DER,
		keytype.RSARS256, keytype.RSAPS256:
		key, err := PubKeyBytesToKey(bytes, keyType)
		if err != nil {
			return nil, err
		}

		return JWKFromKey(key)
	default:
		return nil, fmt.Errorf("convertPubKeyJWK: invalid key type: %s", keyType)
	}
}

func getECDSACurve(keyType keytype.KeyType) elliptic.Curve {
	switch keyType { //nolint:exhaustive // non-EC key types return nil
	case keytype.ECDSAP256IEEEP1363, keytype.ECDSAP256DER:
		return elliptic.P256()
	case keytype.ECDSAP384IEEEP1363, keytype.ECDSAP384DER:
		return elliptic.P384()
	case keytype.ECDSAP521IEEEP1363, keytype.ECDSAP521DER:
		return elliptic.P521()
	case keytype.ECDSASecp256k1IEEEP1363, keytype.ECDSASecp256k1DER:
		return btcec.S256()
	}

	return nil
}

type publicKeyInfo struct {
	Raw       asn1.RawContent
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

func parseSecp256k1DER(keyBytes []byte) (*ecdsa.PublicKey, error) {
	var (
		pki    publicKeyInfo
		rest   []byte
		err    error
		pubKey *btcec.PublicKey
	)

	if rest, err = asn1.Unmarshal(keyBytes, &pki); err != nil {
		return nil, err
	} else if len(rest) != 0 {
		return nil, errors.New("x509: trailing data after ASN.1 of public-key")
	}

	pubKey, err = btcec.ParsePubKey(pki.PublicKey.RightAlign())
	if err != nil {
		return nil, err
	}

	return pubKey.ToECDSA(), nil
}
