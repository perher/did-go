/*
Copyright SecureKey Technologies Inc. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package store

import (
	"fmt"
	"slices"
	"sync"

	"github.com/google/uuid"
)

// RemoteProviderRecord is a record in store with remote provider info.
type RemoteProviderRecord struct {
	ID       string `json:"id"`
	Endpoint string `json:"endpoint"`
}

// RemoteProviderStore represents a repository for remote context provider operations.
type RemoteProviderStore interface {
	Get(id string) (*RemoteProviderRecord, error)
	GetAll() ([]RemoteProviderRecord, error)
	Save(endpoint string) (*RemoteProviderRecord, error)
	Delete(id string) error
}

// RemoteProviderStoreImpl is the default, in-memory implementation of remote provider repository.
// It is safe for concurrent use.
type RemoteProviderStoreImpl struct {
	mu      sync.RWMutex
	records []RemoteProviderRecord
}

// NewRemoteProviderStore returns a new, empty instance of RemoteProviderStoreImpl.
func NewRemoteProviderStore() *RemoteProviderStoreImpl {
	return &RemoteProviderStoreImpl{}
}

// Get returns a remote provider record from the store.
func (s *RemoteProviderStoreImpl) Get(id string) (*RemoteProviderRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, r := range s.records {
		if r.ID == id {
			return &r, nil
		}
	}

	return nil, fmt.Errorf("get remote provider from store: %w", ErrDataNotFound)
}

// GetAll returns all remote provider records in the order they were saved.
func (s *RemoteProviderStoreImpl) GetAll() ([]RemoteProviderRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return slices.Clone(s.records), nil
}

// Save creates a new remote provider record and saves it.
// If record with given endpoint already exists in the store, it is returned to the caller.
func (s *RemoteProviderStoreImpl) Save(endpoint string) (*RemoteProviderRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, r := range s.records {
		if r.Endpoint == endpoint {
			return &r, nil
		}
	}

	record := RemoteProviderRecord{
		ID:       uuid.New().String(),
		Endpoint: endpoint,
	}

	s.records = append(s.records, record)

	return &record, nil
}

// Delete deletes a remote provider record. Deleting a record that doesn't exist is not an error.
func (s *RemoteProviderStoreImpl) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.records = slices.DeleteFunc(s.records, func(r RemoteProviderRecord) bool { return r.ID == id })

	return nil
}
