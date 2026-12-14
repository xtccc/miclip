package app

import (
	"sort"
	"strings"
	"sync"

	"github.com/xtccc/miclip/internal/store"
)

// MemoryStore is the history used when the real store cannot open, so the
// window still works on first run or while the database package is being
// built. It implements store.Store.
type MemoryStore struct {
	mu      sync.Mutex
	next    int64
	entries []store.Entry
	closed  bool
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{next: 1}
}

func (m *MemoryStore) Add(e store.Entry) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return 0, errClosedStore
	}
	id := m.next
	m.next++
	e.ID = id
	m.entries = append(m.entries, e)
	sort.SliceStable(m.entries, func(i, j int) bool {
		return m.entries[i].Created.After(m.entries[j].Created)
	})
	return id, nil
}

func (m *MemoryStore) List(query string, limit int) ([]store.Entry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, errClosedStore
	}
	q := strings.ToLower(strings.TrimSpace(query))
	out := make([]store.Entry, 0, len(m.entries))
	for _, e := range m.entries {
		if q == "" || EntryMatches(e, q) {
			out = append(out, e)
		}
	}
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *MemoryStore) Get(id int64) (store.Entry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.entries {
		if e.ID == id {
			return e, nil
		}
	}
	return store.Entry{}, ErrNotFound
}

func (m *MemoryStore) Delete(id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, e := range m.entries {
		if e.ID == id {
			m.entries = append(m.entries[:i], m.entries[i+1:]...)
			return nil
		}
	}
	return ErrNotFound
}

func (m *MemoryStore) Clear() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.entries = nil
	return nil
}

func (m *MemoryStore) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	return nil
}

var errClosedStore = errString("历史存储已关闭")

type errString string

func (e errString) Error() string { return string(e) }
