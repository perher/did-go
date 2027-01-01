/*
Copyright SecureKey Technologies Inc. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package store_test

import (
	"bytes"
	"encoding/json"
	"sync"
	"testing"

	jsonld "github.com/piprate/json-gold/ld"
	"github.com/stretchr/testify/require"

	ldcontext "github.com/perher/did-go/doc/ld/context"
	"github.com/perher/did-go/doc/ld/context/embed"
	ldstore "github.com/perher/did-go/doc/ld/store"
)

const (
	sampleJSONLDContext = `
{
  "@context": {
    "name": "http://xmlns.com/foaf/0.1/name",
    "homepage": {
      "@id": "http://xmlns.com/foaf/0.1/homepage",
      "@type": "@id"
    }
  }
}`
	sampleContextURL = "https://example.com/context.jsonld"
)

func TestContextStoreImpl_Get(t *testing.T) {
	t.Run("Success", func(t *testing.T) {
		contextStore := ldstore.NewContextStore()

		want := getRemoteDocument(t, json.RawMessage(sampleJSONLDContext))
		want.DocumentURL = "https://example.com/document.jsonld"

		require.NoError(t, contextStore.Put(sampleContextURL, want))

		got, err := contextStore.Get(sampleContextURL)
		require.NoError(t, err)
		require.Equal(t, want, got)
	})

	t.Run("Context not found", func(t *testing.T) {
		rd, err := ldstore.NewContextStore().Get(sampleContextURL)

		require.Nil(t, rd)
		require.ErrorIs(t, err, ldstore.ErrDataNotFound)
	})

	t.Run("Changes to a returned document don't affect the store", func(t *testing.T) {
		contextStore := ldstore.NewContextStore()
		importSampleContext(t, contextStore)

		rd, err := contextStore.Get(sampleContextURL)
		require.NoError(t, err)

		delete(rd.Document.(map[string]any), "@context")

		rd, err = contextStore.Get(sampleContextURL)
		require.NoError(t, err)
		require.Equal(t, getRemoteDocument(t, json.RawMessage(sampleJSONLDContext)), rd)
	})
}

func TestContextStoreImpl_Put(t *testing.T) {
	t.Run("Empty URL", func(t *testing.T) {
		err := ldstore.NewContextStore().Put("", getRemoteDocument(t, json.RawMessage(sampleJSONLDContext)))
		require.ErrorContains(t, err, "context URL cannot be empty")
	})

	t.Run("Fail to marshal remote document", func(t *testing.T) {
		err := ldstore.NewContextStore().Put(sampleContextURL, &jsonld.RemoteDocument{Document: make(chan int)})
		require.ErrorContains(t, err, "marshal remote document")
	})
}

func TestContextStoreImpl_Import(t *testing.T) {
	t.Run("Import embedded contexts repeatedly", func(t *testing.T) {
		contextStore := ldstore.NewContextStore()

		require.NoError(t, contextStore.Import(embed.Contexts))
		require.NoError(t, contextStore.Import(embed.Contexts))

		for _, c := range embed.Contexts {
			rd, err := contextStore.Get(c.URL)
			require.NoError(t, err)
			require.Equal(t, c.DocumentURL, rd.DocumentURL)
			require.NotNil(t, rd.Document)
		}
	})

	t.Run("Import outdated contexts", func(t *testing.T) {
		contextStore := ldstore.NewContextStore()

		contexts := []ldcontext.Document{
			{
				URL:     sampleContextURL,
				Content: json.RawMessage(`{"@context":"original-context"}`),
			},
		}

		require.NoError(t, contextStore.Import(contexts))
		assertContextInStore(t, contextStore, sampleContextURL, "original-context")

		contexts[0].Content = json.RawMessage(`{"@context":"updated-context"}`)

		require.NoError(t, contextStore.Import(contexts))
		assertContextInStore(t, contextStore, sampleContextURL, "updated-context")
	})

	t.Run("Nothing is imported if a document is invalid", func(t *testing.T) {
		valid := ldcontext.Document{URL: sampleContextURL, Content: json.RawMessage(sampleJSONLDContext)}

		for name, tt := range map[string]struct {
			invalid ldcontext.Document
			wantErr string
		}{
			"no content": {ldcontext.Document{URL: "url"}, "document from reader"},
			"no URL":     {ldcontext.Document{Content: valid.Content}, "context URL cannot be empty"},
		} {
			t.Run(name, func(t *testing.T) {
				contextStore := ldstore.NewContextStore()

				err := contextStore.Import([]ldcontext.Document{valid, tt.invalid})
				require.ErrorContains(t, err, tt.wantErr)

				_, err = contextStore.Get(sampleContextURL)
				require.ErrorIs(t, err, ldstore.ErrDataNotFound)
			})
		}
	})
}

func TestContextStoreImpl_Delete(t *testing.T) {
	t.Run("Delete matched contexts", func(t *testing.T) {
		contextStore := ldstore.NewContextStore()
		importSampleContext(t, contextStore)

		err := contextStore.Delete([]ldcontext.Document{
			{
				URL:     sampleContextURL,
				Content: json.RawMessage(sampleJSONLDContext),
			},
		})
		require.NoError(t, err)

		_, err = contextStore.Get(sampleContextURL)
		require.ErrorIs(t, err, ldstore.ErrDataNotFound)
	})

	t.Run("Keep contexts with other content", func(t *testing.T) {
		contextStore := ldstore.NewContextStore()
		importSampleContext(t, contextStore)

		err := contextStore.Delete([]ldcontext.Document{
			{
				URL:     sampleContextURL,
				Content: json.RawMessage(`{"@context":"other"}`),
			},
		})
		require.NoError(t, err)

		_, err = contextStore.Get(sampleContextURL)
		require.NoError(t, err)
	})

	t.Run("Fail to read context document file", func(t *testing.T) {
		err := ldstore.NewContextStore().Delete([]ldcontext.Document{{URL: sampleContextURL}})
		require.ErrorContains(t, err, "document from reader")
	})
}

func TestContextStoreImpl_Concurrency(t *testing.T) {
	contextStore := ldstore.NewContextStore()
	importSampleContext(t, contextStore)

	rd := getRemoteDocument(t, json.RawMessage(sampleJSONLDContext))

	var wg sync.WaitGroup

	for range 10 {
		wg.Go(func() {
			_, err := contextStore.Get(sampleContextURL)
			if err != nil {
				t.Error(err)
			}

			if err = contextStore.Put(sampleContextURL, rd); err != nil {
				t.Error(err)
			}
		})
	}

	wg.Wait()
}

func assertContextInStore(t *testing.T, store ldstore.ContextStore, url, value string) {
	t.Helper()

	rd, err := store.Get(url)
	require.NoError(t, err)
	require.Equal(t, value, rd.Document.(map[string]any)["@context"])
}

func importSampleContext(t *testing.T, store ldstore.ContextStore) {
	t.Helper()

	require.NoError(t, store.Import([]ldcontext.Document{
		{
			URL:     sampleContextURL,
			Content: json.RawMessage(sampleJSONLDContext),
		},
	}))
}

func getRemoteDocument(t *testing.T, content json.RawMessage) *jsonld.RemoteDocument {
	t.Helper()

	document, err := jsonld.DocumentFromReader(bytes.NewReader(content))
	require.NoError(t, err)

	return &jsonld.RemoteDocument{Document: document}
}
