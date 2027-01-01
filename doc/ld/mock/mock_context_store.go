/*
Copyright SecureKey Technologies Inc. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package mock

import (
	jsonld "github.com/piprate/json-gold/ld"

	"github.com/perher/did-go/doc/ld/context"
	"github.com/perher/did-go/doc/ld/store"
)

// ContextStore is a mock JSON-LD context store. It is an in-memory store that fails with the errors that are set.
type ContextStore struct {
	*store.ContextStoreImpl

	ErrGet    error
	ErrPut    error
	ErrImport error
	ErrDelete error
}

// NewMockContextStore returns a new instance of ContextStore.
func NewMockContextStore() *ContextStore {
	return &ContextStore{ContextStoreImpl: store.NewContextStore()}
}

// Get returns ErrGet or the JSON-LD remote document from the store by context url.
func (s *ContextStore) Get(u string) (*jsonld.RemoteDocument, error) {
	if s.ErrGet != nil {
		return nil, s.ErrGet
	}

	return s.ContextStoreImpl.Get(u)
}

// Put returns ErrPut or saves JSON-LD remote document under key u (context url).
func (s *ContextStore) Put(u string, rd *jsonld.RemoteDocument) error {
	if s.ErrPut != nil {
		return s.ErrPut
	}

	return s.ContextStoreImpl.Put(u, rd)
}

// Import returns ErrImport or imports contexts.
func (s *ContextStore) Import(documents []context.Document) error {
	if s.ErrImport != nil {
		return s.ErrImport
	}

	return s.ContextStoreImpl.Import(documents)
}

// Delete returns ErrDelete or deletes matched context documents.
func (s *ContextStore) Delete(documents []context.Document) error {
	if s.ErrDelete != nil {
		return s.ErrDelete
	}

	return s.ContextStoreImpl.Delete(documents)
}
