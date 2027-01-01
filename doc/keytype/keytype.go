/*
 Copyright SecureKey Technologies Inc. All Rights Reserved.

 SPDX-License-Identifier: Apache-2.0
*/

// Package keytype defines the key types.
package keytype

// KeyType represents a type of key.
type KeyType string

const (
	// ECDSAP256DER key type value.
	ECDSAP256DER KeyType = "ECDSAP256DER"
	// ECDSAP384DER key type value.
	ECDSAP384DER KeyType = "ECDSAP384DER"
	// ECDSAP521DER key type value.
	ECDSAP521DER KeyType = "ECDSAP521DER"
	// ECDSASecp256k1DER key type value.
	ECDSASecp256k1DER KeyType = "ECDSASecp256k1DER"
	// ECDSAP256IEEEP1363 key type value.
	ECDSAP256IEEEP1363 KeyType = "ECDSAP256IEEEP1363"
	// ECDSAP384IEEEP1363 key type value.
	ECDSAP384IEEEP1363 KeyType = "ECDSAP384IEEEP1363"
	// ECDSAP521IEEEP1363 key type value.
	ECDSAP521IEEEP1363 KeyType = "ECDSAP521IEEEP1363"
	// ECDSASecp256k1IEEEP1363 key type value.
	ECDSASecp256k1IEEEP1363 KeyType = "ECDSASecp256k1IEEEP1363"
	// ED25519 key type value.
	ED25519 KeyType = "ED25519"
	// RSARS256 key type value.
	RSARS256 KeyType = "RSARS256"
	// RSAPS256 key type value.
	RSAPS256 KeyType = "RSAPS256"
	// X25519ECDHKW key type value.
	X25519ECDHKW KeyType = "X25519ECDHKW"
)
