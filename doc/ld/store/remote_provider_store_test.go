/*
Copyright SecureKey Technologies Inc. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package store_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	ldstore "github.com/perher/did-go/doc/ld/store"
)

func TestRemoteProviderStoreImpl(t *testing.T) {
	store := ldstore.NewRemoteProviderStore()

	first, err := store.Save("endpoint")
	require.NoError(t, err)
	require.NotEmpty(t, first.ID)
	require.Equal(t, "endpoint", first.Endpoint)

	second, err := store.Save("endpoint2")
	require.NoError(t, err)
	require.NotEqual(t, first.ID, second.ID)

	t.Run("Return existing remote provider record", func(t *testing.T) {
		record, err := store.Save("endpoint")
		require.NoError(t, err)
		require.Equal(t, first, record)
	})

	t.Run("Get", func(t *testing.T) {
		record, err := store.Get(second.ID)
		require.NoError(t, err)
		require.Equal(t, second, record)
	})

	t.Run("Get all", func(t *testing.T) {
		records, err := store.GetAll()
		require.NoError(t, err)
		require.Equal(t, []ldstore.RemoteProviderRecord{*first, *second}, records)
	})

	t.Run("Delete", func(t *testing.T) {
		require.NoError(t, store.Delete(first.ID))
		require.NoError(t, store.Delete("unknown"))

		_, err := store.Get(first.ID)
		require.ErrorIs(t, err, ldstore.ErrDataNotFound)

		records, err := store.GetAll()
		require.NoError(t, err)
		require.Equal(t, []ldstore.RemoteProviderRecord{*second}, records)
	})
}
