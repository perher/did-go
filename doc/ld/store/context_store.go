/*
Copyright SecureKey Technologies Inc. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"sync"

	jsonld "github.com/piprate/json-gold/ld"

	ldcontext "github.com/perher/did-go/doc/ld/context"
)

// ErrDataNotFound is returned when a context or a remote provider record is not found in the store.
var ErrDataNotFound = errors.New("data not found")

var errEmptyURL = errors.New("context URL cannot be empty")

// ContextStore represents a repository for JSON-LD context operations.
type ContextStore interface {
	Get(u string) (*jsonld.RemoteDocument, error)
	Put(u string, rd *jsonld.RemoteDocument) error
	Import(documents []ldcontext.Document) error
	Delete(documents []ldcontext.Document) error
}

// ContextStoreImpl is the default, in-memory implementation of JSON-LD context repository.
// It is safe for concurrent use.
type ContextStoreImpl struct {
	mu sync.RWMutex
	// contexts holds serialized documents, so that callers of Get never share a mutable document.
	contexts map[string][]byte
}

// NewContextStore returns a new, empty instance of ContextStoreImpl.
func NewContextStore() *ContextStoreImpl {
	return &ContextStoreImpl{contexts: make(map[string][]byte)}
}

// Get returns JSON-LD remote document from the store by context url.
func (s *ContextStoreImpl) Get(u string) (*jsonld.RemoteDocument, error) {
	s.mu.RLock()
	b, ok := s.contexts[u]
	s.mu.RUnlock()

	if !ok {
		return nil, fmt.Errorf("get context from store: %w", ErrDataNotFound)
	}

	var rd jsonld.RemoteDocument

	if err := json.Unmarshal(b, &rd); err != nil {
		return nil, fmt.Errorf("unmarshal context document: %w", err)
	}

	return &rd, nil
}

// Put saves JSON-LD remote document under key u (context url).
func (s *ContextStoreImpl) Put(u string, rd *jsonld.RemoteDocument) error {
	if u == "" {
		return fmt.Errorf("put remote document: %w", errEmptyURL)
	}

	b, err := json.Marshal(rd)
	if err != nil {
		return fmt.Errorf("marshal remote document: %w", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.contexts[u] = b

	return nil
}

// Import imports JSON-LD contexts, replacing contexts with the same URL.
// Nothing is imported if any of the documents is invalid.
func (s *ContextStoreImpl) Import(documents []ldcontext.Document) error {
	contexts := make(map[string][]byte, len(documents))

	for _, d := range documents {
		if d.URL == "" {
			return fmt.Errorf("save context documents: %w", errEmptyURL)
		}

		b, err := getRemoteDocumentBytes(d)
		if err != nil {
			return fmt.Errorf("get remote document bytes: %w", err)
		}

		contexts[d.URL] = b
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	maps.Copy(s.contexts, contexts)

	return nil
}

// Delete deletes matched context documents.
// Documents are matched by context URL and ld.RemoteDocument content.
func (s *ContextStoreImpl) Delete(documents []ldcontext.Document) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, d := range documents {
		b, err := getRemoteDocumentBytes(d)
		if err != nil {
			return fmt.Errorf("get remote document bytes: %w", err)
		}

		if stored, ok := s.contexts[d.URL]; ok && bytes.Equal(stored, b) {
			delete(s.contexts, d.URL)
		}
	}

	return nil
}

func getRemoteDocumentBytes(d ldcontext.Document) ([]byte, error) {
	document, err := jsonld.DocumentFromReader(bytes.NewReader(d.Content))
	if err != nil {
		return nil, fmt.Errorf("document from reader: %w", err)
	}

	rd := jsonld.RemoteDocument{
		DocumentURL: d.DocumentURL,
		Document:    document,
	}

	b, err := json.Marshal(rd)
	if err != nil {
		return nil, fmt.Errorf("marshal remote document: %w", err)
	}

	return b, nil
}
