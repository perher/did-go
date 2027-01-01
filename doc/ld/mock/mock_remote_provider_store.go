/*
Copyright SecureKey Technologies Inc. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package mock

import (
	"github.com/perher/did-go/doc/ld/store"
)

// RemoteProviderStore is a mock remote JSON-LD context provider store.
// It is an in-memory store that fails with the errors that are set.
type RemoteProviderStore struct {
	*store.RemoteProviderStoreImpl

	ErrGet    error
	ErrGetAll error
	ErrSave   error
	ErrDelete error
}

// NewMockRemoteProviderStore returns a new instance of RemoteProviderStore.
func NewMockRemoteProviderStore() *RemoteProviderStore {
	return &RemoteProviderStore{RemoteProviderStoreImpl: store.NewRemoteProviderStore()}
}

// Get returns ErrGet or a remote provider record from the store.
func (s *RemoteProviderStore) Get(id string) (*store.RemoteProviderRecord, error) {
	if s.ErrGet != nil {
		return nil, s.ErrGet
	}

	return s.RemoteProviderStoreImpl.Get(id)
}

// GetAll returns ErrGetAll or all remote provider records.
func (s *RemoteProviderStore) GetAll() ([]store.RemoteProviderRecord, error) {
	if s.ErrGetAll != nil {
		return nil, s.ErrGetAll
	}

	return s.RemoteProviderStoreImpl.GetAll()
}

// Save returns ErrSave or saves a remote provider record.
func (s *RemoteProviderStore) Save(endpoint string) (*store.RemoteProviderRecord, error) {
	if s.ErrSave != nil {
		return nil, s.ErrSave
	}

	return s.RemoteProviderStoreImpl.Save(endpoint)
}

// Delete returns ErrDelete or deletes a remote provider record.
func (s *RemoteProviderStore) Delete(id string) error {
	if s.ErrDelete != nil {
		return s.ErrDelete
	}

	return s.RemoteProviderStoreImpl.Delete(id)
}
