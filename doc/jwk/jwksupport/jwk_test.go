/*
Copyright SecureKey Technologies Inc. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package jwksupport

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/stretchr/testify/require"

	"github.com/perher/did-go/doc/jwk"
	"github.com/perher/did-go/doc/keytype"
)

func TestDecodeJWK(t *testing.T) {
	t.Parallel()

	t.Run("Test decode public key success", func(t *testing.T) {
		tests := []struct {
			name    string
			jwkJSON string
		}{
			{
				name: "get public key bytes Ed25519 JWK",
				jwkJSON: `{
							"kty": "OKP",
							"use": "enc",
							"crv": "Ed25519",
							"kid": "sample@sample.id",
							"x": "sEHL6KXs8bUz9Ss2qSWWjhhRMHVjrog0lzFENM132R8",
							"alg": "EdDSA"
						}`,
			},
			{
				name: "get public key bytes X25519 JWK",
				jwkJSON: `{
							"kty": "OKP",
							"use": "enc",
							"crv": "X25519",
							"kid": "sample@sample.id",
							"x": "sEHL6KXs8bUz9Ss2qSWWjhhRMHVjrog0lzFENM132R8"
						}`,
			},
			{
				name: "get public key bytes RSA JWK",
				jwkJSON: `{
							"kty": "RSA",
							"e": "AQAB",
							"use": "enc",
							"kid": "sample@sample.id",
							"alg": "RS256",
							"n": "1hOl09BUnwY7jFBqoZKa4XDmIuc0YFb4y_5ThiHhLRW68aNG5Vo23n3ugND2GK3PsguZqJ_HrWCGVuVlKTmFg` +
					`JWQD9ZnVcYqScgHpQRhxMBi86PIvXR01D_PWXZZjvTRakpvQxUT5bVBdWnaBHQoxDBt0YIVi5a7x-gXB1aDlts4RTMpfS9BPmEjX` +
					`4lciozwS6Ow_wTO3C2YGa_Our0ptIxr-x_3sMbPCN8Fe_iaBDezeDAm39xCNjFa1E735ipXA4eUW_6SzFJ5-bM2UKba2WE6xUaEa5G1` +
					`MDDHCG5LKKd6Mhy7SSAzPOR2FTKYj89ch2asCPlbjHTu8jS6Iy8"
						}`,
			},
			{
				name: "get public key bytes EC P-256 JWK",
				jwkJSON: `{
							"kty": "EC",
							"use": "enc",
							"crv": "P-256",
							"kid": "sample@sample.id",
							"x": "JR7nhI47w7bxrNkp7Xt1nbmozNn-RB2Q-PWi7KHT8J0",
							"y": "iXmKtH0caOgB1vV0CQwinwK999qdDvrssKhdbiAz9OI",
							"alg": "ES256"
						}`,
			},
			{
				name: "get public key bytes EC P-384 JWK",
				jwkJSON: `{
							"kty": "EC",
							"use": "enc",
							"crv": "P-384",
							"kid": "sample@sample.id",
							"x": "GGFw14WnABx5S__MLwjy7WPgmPzCNbygbJikSqwx1nQ7APAiIyLeiAeZnAFQSr8C",
							"y": "Bjev4lkaRbd4Ery0vnO8Ox4QgIDGbuflmFq0HhL-QHIe3KhqxrqZqbQYGlDNudEv",
							"alg": "ES384"
						}`,
			},
			{
				name: "get public key bytes EC P-521 JWK",
				jwkJSON: `{
							"kty": "EC",
							"use": "enc",
							"crv": "P-521",
							"kid": "sample@sample.id",
							"x": "AZi-AxJkB09qw8dBnNrz53xM-wER0Y5IYXSEWSTtzI5Sdv_5XijQn9z-vGz1pMdww-C75GdpAzp2ghejZJSxbAd6",
							"y": "AZzRvW8NBytGNbF3dyNOMHB0DHCOzGp8oYBv_ZCyJbQUUnq-TYX7j8-PlKe9Ce5acxZzrcUKVtJ4I8JgI5x9oXIW",
							"alg": "ES512"
						}`,
			},
			{
				name: "get public key bytes EC SECP256K1 JWK",
				jwkJSON: `{
    						"kty": "EC",
        					"use": "enc",
        					"crv": "secp256k1",
        					"kid": "sample@sample.id",
        					"x": "YRrvJocKf39GpdTnd-zBFE0msGDqawR-Cmtc6yKoFsM",
        					"y": "kE-dMH9S3mxnTXo0JFEhraCU_tVYFDfpu9tpP1LfVKQ",
        					"alg": "ES256K"
						}`,
			},
			{
				name: "get private key bytes EC SECP256K1 JWK",
				jwkJSON: `{
							"kty": "EC",
							"d": "Lg5xrN8Usd_T-MfqBIs3bUWQCNsXY8hGU-Ru3Joom8E",
							"use": "sig",
							"crv": "secp256k1",
							"kid": "sample@sample.id",
							"x": "dv6X5DheBaFWR2H_yv9pUI2dcmL2XX8m7zgFc9Coaqg",
							"y": "AUVSmytVWP350kV1RHhQ6AcCWaJj8AFt4aNLlDws7C4",
							"alg": "ES256K"
						}`,
			},
		}

		t.Parallel()

		for _, test := range tests {
			tc := test
			t.Run(tc.name, func(t *testing.T) {
				var jwkKey jwk.JWK

				err := json.Unmarshal([]byte(tc.jwkJSON), &jwkKey)
				require.NoError(t, err)

				pkBytes, err := jwkKey.PublicKeyBytes()
				require.NoError(t, err)
				require.NotEmpty(t, pkBytes)

				jwkBytes, err := json.Marshal(&jwkKey)
				require.NoError(t, err)
				require.NotEmpty(t, jwkBytes)

				switch tc.name {
				case "get public key bytes X25519 JWK":
					jwkKey1, err := JWKFromX25519Key(jwkKey.Key.([]byte))
					require.NoError(t, err)
					require.NotNil(t, jwkKey1)
					require.Equal(t, x25519Crv, jwkKey1.Crv)
					require.Equal(t, 32, len(jwkKey1.Key.([]byte)))
					require.Equal(t, okpKty, jwkKey1.Kty)

					newJWK, err := PubKeyBytesToJWK(jwkKey.Key.([]byte), keytype.X25519ECDHKW)
					require.NoError(t, err)
					require.Equal(t, x25519Crv, newJWK.Crv)
					require.Equal(t, 32, len(newJWK.Key.([]byte)))
					require.Equal(t, okpKty, newJWK.Kty)
				case "get public key bytes Ed25519 JWK":
					jwkKey3, err := JWKFromKey(jwkKey.Key)
					require.NoError(t, err)
					require.NotNil(t, jwkKey3)
					require.Equal(t, "Ed25519", jwkKey3.Crv)
					require.Equal(t, ed25519.PublicKeySize, len(jwkKey3.Key.(ed25519.PublicKey)))
					require.Equal(t, okpKty, jwkKey3.Kty)

					newJWK, err := PubKeyBytesToJWK(pkBytes, keytype.ED25519)
					require.NoError(t, err)
					require.NotNil(t, newJWK)
					require.Equal(t, "Ed25519", newJWK.Crv)
					require.Equal(t, ed25519.PublicKeySize, len(newJWK.Key.(ed25519.PublicKey)))
					require.Equal(t, okpKty, newJWK.Kty)
				case "get public key bytes EC SECP256K1 JWK":
					jwkKey8, err := JWKFromKey(jwkKey.Key)
					require.NoError(t, err)
					require.NotNil(t, jwkKey8)
					require.Equal(t, btcec.S256().Params().Name, jwkKey8.Crv)
					require.Equal(t, "EC", jwkKey8.Kty)
					ecKey, ok := jwkKey8.Key.(*ecdsa.PublicKey)
					require.True(t, ok)
					require.Equal(t, "YRrvJocKf39GpdTnd-zBFE0msGDqawR-Cmtc6yKoFsM",
						base64.RawURLEncoding.EncodeToString(ecKey.X.Bytes()))
					require.Equal(t, "kE-dMH9S3mxnTXo0JFEhraCU_tVYFDfpu9tpP1LfVKQ",
						base64.RawURLEncoding.EncodeToString(ecKey.Y.Bytes()))

					newJWK, err := PubKeyBytesToJWK(pkBytes, keytype.ECDSASecp256k1IEEEP1363)
					require.NoError(t, err)
					require.NotNil(t, newJWK)
					require.Equal(t, btcec.S256().Params().Name, newJWK.Crv)
					require.Equal(t, "EC", newJWK.Kty)
					ecKey, ok = newJWK.Key.(*ecdsa.PublicKey)
					require.True(t, ok)
					require.Equal(t, "YRrvJocKf39GpdTnd-zBFE0msGDqawR-Cmtc6yKoFsM",
						base64.RawURLEncoding.EncodeToString(ecKey.X.Bytes()))
					require.Equal(t, "kE-dMH9S3mxnTXo0JFEhraCU_tVYFDfpu9tpP1LfVKQ",
						base64.RawURLEncoding.EncodeToString(ecKey.Y.Bytes()))

				case "get public key bytes EC P-256 JWK":
					jwkKey4, err := JWKFromKey(jwkKey.Key)
					require.NoError(t, err)
					require.NotNil(t, jwkKey4)
					require.Equal(t, elliptic.P256().Params().Name, jwkKey4.Crv)
					require.Equal(t, "EC", jwkKey4.Kty)
					ecKey, ok := jwkKey4.Key.(*ecdsa.PublicKey)
					require.True(t, ok)
					require.Equal(t, "JR7nhI47w7bxrNkp7Xt1nbmozNn-RB2Q-PWi7KHT8J0",
						base64.RawURLEncoding.EncodeToString(ecKey.X.Bytes()))
					require.Equal(t, "iXmKtH0caOgB1vV0CQwinwK999qdDvrssKhdbiAz9OI",
						base64.RawURLEncoding.EncodeToString(ecKey.Y.Bytes()))

					newJWK, err := PubKeyBytesToJWK(pkBytes, keytype.ECDSAP256IEEEP1363)
					require.NoError(t, err)
					require.NotNil(t, newJWK)
					require.Equal(t, elliptic.P256().Params().Name, newJWK.Crv)
					require.Equal(t, "EC", newJWK.Kty)
					ecKey, ok = newJWK.Key.(*ecdsa.PublicKey)
					require.True(t, ok)
					require.Equal(t, "JR7nhI47w7bxrNkp7Xt1nbmozNn-RB2Q-PWi7KHT8J0",
						base64.RawURLEncoding.EncodeToString(ecKey.X.Bytes()))
					require.Equal(t, "iXmKtH0caOgB1vV0CQwinwK999qdDvrssKhdbiAz9OI",
						base64.RawURLEncoding.EncodeToString(ecKey.Y.Bytes()))
				case "get public key bytes EC P-384 JWK":
					jwkKey5, err := JWKFromKey(jwkKey.Key)
					require.NoError(t, err)
					require.NotNil(t, jwkKey5)
					require.Equal(t, elliptic.P384().Params().Name, jwkKey5.Crv)
					require.Equal(t, "EC", jwkKey5.Kty)
					ecKey, ok := jwkKey5.Key.(*ecdsa.PublicKey)
					require.True(t, ok)
					require.Equal(t, "GGFw14WnABx5S__MLwjy7WPgmPzCNbygbJikSqwx1nQ7APAiIyLeiAeZnAFQSr8C",
						base64.RawURLEncoding.EncodeToString(ecKey.X.Bytes()))
					require.Equal(t, "Bjev4lkaRbd4Ery0vnO8Ox4QgIDGbuflmFq0HhL-QHIe3KhqxrqZqbQYGlDNudEv",
						base64.RawURLEncoding.EncodeToString(ecKey.Y.Bytes()))

					newJWK, err := PubKeyBytesToJWK(pkBytes, keytype.ECDSAP384IEEEP1363)
					require.NoError(t, err)
					require.NotNil(t, newJWK)
					require.Equal(t, elliptic.P384().Params().Name, newJWK.Crv)
					require.Equal(t, "EC", newJWK.Kty)
					ecKey, ok = newJWK.Key.(*ecdsa.PublicKey)
					require.True(t, ok)
					require.Equal(t, "GGFw14WnABx5S__MLwjy7WPgmPzCNbygbJikSqwx1nQ7APAiIyLeiAeZnAFQSr8C",
						base64.RawURLEncoding.EncodeToString(ecKey.X.Bytes()))
					require.Equal(t, "Bjev4lkaRbd4Ery0vnO8Ox4QgIDGbuflmFq0HhL-QHIe3KhqxrqZqbQYGlDNudEv",
						base64.RawURLEncoding.EncodeToString(ecKey.Y.Bytes()))
				case "get public key bytes EC P-521 JWK":
					jwkKey6, err := JWKFromKey(jwkKey.Key)
					require.NoError(t, err)
					require.NotNil(t, jwkKey6)
					require.Equal(t, elliptic.P521().Params().Name, jwkKey6.Crv)
					require.Equal(t, "EC", jwkKey6.Kty)
					ecKey, ok := jwkKey6.Key.(*ecdsa.PublicKey)
					require.True(t, ok)
					require.Equal(t, "AZi-AxJkB09qw8dBnNrz53xM-wER0Y5IYXSEWSTtzI5Sdv_5XijQn9z-vGz1pMdww-C75GdpAzp2ghejZJSxbAd6",
						base64.RawURLEncoding.EncodeToString(ecKey.X.Bytes()))
					require.Equal(t, "AZzRvW8NBytGNbF3dyNOMHB0DHCOzGp8oYBv_ZCyJbQUUnq-TYX7j8-PlKe9Ce5acxZzrcUKVtJ4I8JgI5x9oXIW",
						base64.RawURLEncoding.EncodeToString(ecKey.Y.Bytes()))

					newJWK, err := PubKeyBytesToJWK(pkBytes, keytype.ECDSAP521IEEEP1363)
					require.NoError(t, err)
					require.NotNil(t, newJWK)
					require.Equal(t, elliptic.P521().Params().Name, newJWK.Crv)
					require.Equal(t, "EC", newJWK.Kty)
					ecKey, ok = newJWK.Key.(*ecdsa.PublicKey)
					require.True(t, ok)
					require.Equal(t, "AZi-AxJkB09qw8dBnNrz53xM-wER0Y5IYXSEWSTtzI5Sdv_5XijQn9z-vGz1pMdww-C75GdpAzp2ghejZJSxbAd6",
						base64.RawURLEncoding.EncodeToString(ecKey.X.Bytes()))
					require.Equal(t, "AZzRvW8NBytGNbF3dyNOMHB0DHCOzGp8oYBv_ZCyJbQUUnq-TYX7j8-PlKe9Ce5acxZzrcUKVtJ4I8JgI5x9oXIW",
						base64.RawURLEncoding.EncodeToString(ecKey.Y.Bytes()))
				default:
					jwkKey7, err := JWKFromKey(jwkKey.Key)
					require.NoError(t, err)
					require.NotNil(t, jwkKey7)
				}
			})
		}
	})
}

func TestJWKFromPublicKeyFailure(t *testing.T) {
	key, err := JWKFromKey(nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "create JWK")
	require.Nil(t, key)
}

func TestJWKFromX25519KeyFailure(t *testing.T) {
	key, err := JWKFromX25519Key([]byte(strings.Repeat("a", 33))) // try to create a key larger than X25519
	require.EqualError(t, err, "create JWK: marshalX25519: invalid key")
	require.Nil(t, key)

	key, err = JWKFromX25519Key(nil) // try to create a nil key
	require.EqualError(t, err, "create JWK: marshalX25519: invalid key")
	require.Nil(t, key)
}

func TestPubKeyBytesToKey(t *testing.T) {
	tt := []struct {
		keyTypes   []keytype.KeyType
		getKey     func(keyType keytype.KeyType) ([]byte, error)
		expectType any
	}{
		{
			keyTypes: []keytype.KeyType{keytype.ED25519},
			getKey: func(keytype.KeyType) ([]byte, error) {
				pubKey, _, err := ed25519.GenerateKey(rand.Reader)
				return pubKey, err
			},
			expectType: ed25519.PublicKey{},
		},
		{
			keyTypes: []keytype.KeyType{keytype.X25519ECDHKW},
			getKey: func(keytype.KeyType) ([]byte, error) {
				pubKeyBytes := make([]byte, 32)
				_, err := rand.Read(pubKeyBytes)

				return pubKeyBytes, err
			},
			expectType: []byte{},
		},
		{
			keyTypes: []keytype.KeyType{
				keytype.ECDSAP256IEEEP1363,
				keytype.ECDSAP384IEEEP1363,
				keytype.ECDSAP521IEEEP1363,
				keytype.ECDSASecp256k1IEEEP1363,
			},
			getKey: func(keyType keytype.KeyType) ([]byte, error) {
				crv := getECDSACurve(keyType)
				privKey, err := ecdsa.GenerateKey(crv, rand.Reader)
				if err != nil {
					return nil, err
				}

				keyBytes := elliptic.Marshal(crv, privKey.X, privKey.Y) //nolint:staticcheck // no drop-in replacement: crypto/ecdh lacks secp256k1 and errors where this panics
				return keyBytes, nil
			},
			expectType: &ecdsa.PublicKey{},
		},
		{
			keyTypes: []keytype.KeyType{
				keytype.ECDSAP256DER,
				keytype.ECDSAP384DER,
				keytype.ECDSAP521DER,
			},
			getKey: func(keyType keytype.KeyType) ([]byte, error) {
				crv := getECDSACurve(keyType)
				privKey, err := ecdsa.GenerateKey(crv, rand.Reader)
				if err != nil {
					return nil, err
				}

				return x509.MarshalPKIXPublicKey(&privKey.PublicKey)
			},
			expectType: &ecdsa.PublicKey{},
		},
		{
			keyTypes: []keytype.KeyType{
				keytype.RSARS256,
				keytype.RSAPS256,
			},
			getKey: func(keyType keytype.KeyType) ([]byte, error) {
				key, err := rsa.GenerateKey(rand.Reader, 2048)
				if err != nil {
					return nil, err
				}

				return x509.MarshalPKIXPublicKey(&key.PublicKey)
			},
			expectType: &rsa.PublicKey{},
		},
		{
			keyTypes: []keytype.KeyType{
				keytype.ECDSASecp256k1DER,
			},
			getKey: func(keyType keytype.KeyType) ([]byte, error) {
				priv, err := btcec.NewPrivateKey()
				if err != nil {
					return nil, err
				}

				pubKey := priv.PubKey()

				return marshalSecp256k1DER(pubKey.ToECDSA())
			},
			expectType: &ecdsa.PublicKey{},
		},
	}

	for _, tc := range tt {
		for _, keyType := range tc.keyTypes {
			t.Run(string(keyType), func(t *testing.T) {
				pkBytes, err := tc.getKey(keyType)
				require.NoError(t, err)

				pk, err := PubKeyBytesToKey(pkBytes, keyType)
				require.NoError(t, err)

				require.IsType(t, tc.expectType, pk)
			})
		}
	}

	t.Run("Secp256k1DER parse errors", func(t *testing.T) {
		t.Run("asn.1 data invalid", func(t *testing.T) {
			pkb := []byte("foo bar baz")

			pk, err := PubKeyBytesToKey(pkb, keytype.ECDSASecp256k1DER)
			require.Error(t, err)
			require.Nil(t, pk)
		})

		t.Run("data invalid", func(t *testing.T) {
			pkb := []byte("foo bar baz")

			pk, err := PubKeyBytesToKey(pkb, keytype.ECDSASecp256k1IEEEP1363)
			require.Error(t, err)
			require.Nil(t, pk)
		})

		t.Run("asn.1 input has trailing data", func(t *testing.T) {
			priv, err := btcec.NewPrivateKey()
			require.NoError(t, err)

			pubKey := priv.PubKey()

			pkb, err := marshalSecp256k1DER(pubKey.ToECDSA())
			require.NoError(t, err)

			pkb = append(pkb, 0, 0, 1, 1)

			pk, err := PubKeyBytesToKey(pkb, keytype.ECDSASecp256k1DER)
			require.Error(t, err)
			require.Nil(t, pk)
		})

		t.Run("not Secp256k1 key", func(t *testing.T) {
			priv, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
			require.NoError(t, err)

			pubKey := priv.PublicKey

			pkb, err := marshalSecp256k1DER(&pubKey)
			require.NoError(t, err)

			pkb = append(pkb, 0, 0, 1, 1)

			pk, err := PubKeyBytesToKey(pkb, keytype.ECDSASecp256k1DER)
			require.Error(t, err)
			require.Nil(t, pk)
		})
	})

	t.Run("invalid key type", func(t *testing.T) {
		pkb := []byte("foo bar baz")

		pk, err := PubKeyBytesToKey(pkb, "foo bar")
		require.Error(t, err)
		require.Contains(t, err.Error(), "invalid key type")
		require.Nil(t, pk)
	})
}

func TestPubKeyBytesToJWK(t *testing.T) {
	tests := []struct {
		name    string
		keyType keytype.KeyType
	}{
		{
			name:    "P-256 IEEE1363 test",
			keyType: keytype.ECDSAP256IEEEP1363,
		},
		{
			name:    "P-384 IEEE1363 test",
			keyType: keytype.ECDSAP384IEEEP1363,
		},
		{
			name:    "P-521 IEEE1363 test",
			keyType: keytype.ECDSAP521IEEEP1363,
		},
		{
			name:    "P-256 DER test",
			keyType: keytype.ECDSAP256DER,
		},
		{
			name:    "P-384 DER test",
			keyType: keytype.ECDSAP384DER,
		},
		{
			name:    "P-521 DER test",
			keyType: keytype.ECDSAP521DER,
		},
		{
			name:    "Ed25519 test",
			keyType: keytype.ED25519,
		},
		{
			name:    "X25519 test",
			keyType: keytype.X25519ECDHKW,
		},
		{
			name:    "undefined type test",
			keyType: "undefined",
		},
	}

	t.Parallel()

	for _, test := range tests {
		tc := test
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			switch tc.keyType {
			case keytype.ED25519:
				pubKey, _, err := ed25519.GenerateKey(rand.Reader)
				require.NoError(t, err)

				jwkKey, err := PubKeyBytesToJWK(pubKey, tc.keyType)
				require.NoError(t, err)
				require.NotEmpty(t, jwkKey)
				require.Equal(t, okpKty, jwkKey.Kty)
				require.Equal(t, "Ed25519", jwkKey.Crv)
			case keytype.ECDSAP256IEEEP1363, keytype.ECDSAP384IEEEP1363, keytype.ECDSAP521IEEEP1363:
				crv := getECDSACurve(tc.keyType)
				privKey, err := ecdsa.GenerateKey(crv, rand.Reader)
				require.NoError(t, err)

				keyBytes := elliptic.Marshal(crv, privKey.X, privKey.Y) //nolint:staticcheck // no drop-in replacement: crypto/ecdh lacks secp256k1 and errors where this panics

				jwkKey, err := PubKeyBytesToJWK(keyBytes, tc.keyType)
				require.NoError(t, err)
				require.NotEmpty(t, jwkKey)
				require.Equal(t, "EC", jwkKey.Kty)
				require.Equal(t, crv.Params().Name, jwkKey.Crv)
			case keytype.ECDSAP256DER, keytype.ECDSAP384DER, keytype.ECDSAP521DER:
				crv := getECDSACurve(tc.keyType)
				privKey, err := ecdsa.GenerateKey(crv, rand.Reader)
				require.NoError(t, err)

				keyBytes, err := x509.MarshalPKIXPublicKey(&privKey.PublicKey)
				require.NoError(t, err)

				jwkKey, err := PubKeyBytesToJWK(keyBytes, tc.keyType)
				require.NoError(t, err)
				require.NotEmpty(t, jwkKey)
				require.Equal(t, "EC", jwkKey.Kty)
				require.Equal(t, crv.Params().Name, jwkKey.Crv)

				_, err = PubKeyBytesToJWK([]byte("invalid EC Key"), tc.keyType)
				require.Error(t, err)
				require.Contains(t, err.Error(), "asn1: structure error: tags don't match")

				pubEdKey, _, err := ed25519.GenerateKey(rand.Reader)
				require.NoError(t, err)

				pubEdKeyBytes, err := x509.MarshalPKIXPublicKey(pubEdKey)
				require.NoError(t, err)

				_, err = PubKeyBytesToJWK(pubEdKeyBytes, tc.keyType)
				require.EqualError(t, err, "invalid EC key")
			case keytype.X25519ECDHKW:
				pubKeyBytes := make([]byte, 32)
				_, err := rand.Read(pubKeyBytes)
				require.NoError(t, err)

				jwkKey, err := PubKeyBytesToJWK(pubKeyBytes, tc.keyType)
				require.NoError(t, err)
				require.NotEmpty(t, jwkKey)
				require.Equal(t, okpKty, jwkKey.Kty)
				require.Equal(t, x25519Crv, jwkKey.Crv)
			default:
				_, err := PubKeyBytesToJWK([]byte{}, tc.keyType)
				require.EqualError(t, err, "convertPubKeyJWK: invalid key type: undefined")
			}
		})
	}
}

func TestEmptyCurve(t *testing.T) {
	crv := getECDSACurve(keytype.ED25519)
	require.Empty(t, crv)
}

func TestRSAKeyFailParse(t *testing.T) {
	resultJWK, err := PubKeyBytesToJWK([]byte{0x1}, keytype.RSARS256)
	require.ErrorContains(t, err, "rsa: invalid public key")
	require.Nil(t, resultJWK)
}

func TestRSAKey(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	pubBytes, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)

	resultJWK, err := PubKeyBytesToJWK(pubBytes, keytype.RSARS256)
	require.NoError(t, err)

	require.Equal(t, "RSA", resultJWK.Kty)

	pubKey, ok := resultJWK.Key.(*rsa.PublicKey)
	require.True(t, ok)
	require.True(t, key.PublicKey.Equal(pubKey))
}

type PublicKeyInfo struct {
	Raw       asn1.RawContent
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

func marshalSecp256k1DER(pub *ecdsa.PublicKey) ([]byte, error) {
	publicKeyBytes := elliptic.Marshal(pub.Curve, pub.X, pub.Y) //nolint:staticcheck // no drop-in replacement: crypto/ecdh lacks secp256k1 and errors where this panics

	pki := PublicKeyInfo{
		Algorithm: pkix.AlgorithmIdentifier{
			Algorithm: asn1.ObjectIdentifier{
				2, 0, // incorrect but syntactically valid data to allow asn.1 marshal to succeed
			},
		},
		PublicKey: asn1.BitString{
			Bytes:     publicKeyBytes,
			BitLength: 8 * len(publicKeyBytes),
		},
	}

	out, err := asn1.Marshal(pki)
	if err != nil {
		return nil, err
	}

	return out, nil
}
