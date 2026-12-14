package store

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"

	bolt "go.etcd.io/bbolt"
)

const (
	databaseFile  = "history.db"
	entriesBucket = "entries"
	metaBucket    = "meta"
	nextIDKey     = "nextID"

	// previewRunes is the approximate width of Entry.Preview.
	previewRunes = 120

	defaultListLimit = 200
	maxListLimit     = 500

	openTimeout = 2 * time.Second
)

var (
	// ErrNotFound is returned by Get for an unknown id.
	ErrNotFound = errors.New("store: entry not found")

	// errClosed is returned after Close.
	errClosed = errors.New("store: closed")
)

// bboltStore is the persisted clipboard history. bbolt serialises write
// transactions internally, so a single DB handle is safe for concurrent use.
type bboltStore struct {
	db *bolt.DB

	closeOnce sync.Once
	closeErr  error
}

var _ Store = (*bboltStore)(nil)

// openBbolt opens (and creates when needed) history.db inside dir.
func openBbolt(dir string) (Store, error) {
	if dir == "" {
		dir = "."
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("store: create directory %s: %w", dir, err)
	}
	path := filepath.Join(dir, databaseFile)
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: openTimeout})
	if err != nil {
		return nil, fmt.Errorf("store: open %s: %w", path, err)
	}
	// bolt.Open only applies mode at creation; tighten a pre-existing file.
	if err := os.Chmod(path, 0o600); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: chmod %s: %w", path, err)
	}
	s := &bboltStore{db: db}
	if err := s.init(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// init creates the buckets and seeds the id counter from existing entries.
func (s *bboltStore) init() error {
	return s.db.Update(func(tx *bolt.Tx) error {
		if _, err := tx.CreateBucketIfNotExists([]byte(entriesBucket)); err != nil {
			return fmt.Errorf("store: create entries bucket: %w", err)
		}
		meta, err := tx.CreateBucketIfNotExists([]byte(metaBucket))
		if err != nil {
			return fmt.Errorf("store: create meta bucket: %w", err)
		}
		if raw := meta.Get([]byte(nextIDKey)); len(raw) == 8 {
			return nil
		}
		var next uint64 = 1
		if key, _ := tx.Bucket([]byte(entriesBucket)).Cursor().Last(); len(key) == 8 {
			next = binary.BigEndian.Uint64(key) + 1
		}
		if next == 0 {
			next = 1
		}
		return meta.Put([]byte(nextIDKey), encodeID(next))
	})
}

func (s *bboltStore) Add(e Entry) (int64, error) {
	if s == nil || s.db == nil {
		return 0, errClosed
	}
	if e.Created.IsZero() {
		e.Created = time.Now()
	}
	if e.Preview == "" {
		e.Preview = previewFor(e)
	}

	var id int64
	err := s.db.Update(func(tx *bolt.Tx) error {
		meta := tx.Bucket([]byte(metaBucket))
		entries := tx.Bucket([]byte(entriesBucket))
		if meta == nil || entries == nil {
			return errors.New("store: database is not initialised")
		}
		var next uint64 = 1
		if raw := meta.Get([]byte(nextIDKey)); len(raw) == 8 {
			next = binary.BigEndian.Uint64(raw)
		}
		if next == 0 || next > math.MaxInt64 {
			return errors.New("store: id space exhausted")
		}
		id = int64(next)
		e.ID = id

		data, err := json.Marshal(e)
		if err != nil {
			return fmt.Errorf("store: encode entry: %w", err)
		}
		if err := entries.Put(encodeID(next), data); err != nil {
			return fmt.Errorf("store: write entry %d: %w", id, err)
		}
		return meta.Put([]byte(nextIDKey), encodeID(next+1))
	})
	if err != nil {
		return 0, err
	}
	return id, nil
}

func (s *bboltStore) List(query string, limit int) ([]Entry, error) {
	if s == nil || s.db == nil {
		return nil, errClosed
	}
	if limit <= 0 {
		limit = defaultListLimit
	}
	if limit > maxListLimit {
		limit = maxListLimit
	}
	needle := strings.ToLower(strings.TrimSpace(query))

	entries := make([]Entry, 0, 16)
	err := s.db.View(func(tx *bolt.Tx) error {
		bucket := tx.Bucket([]byte(entriesBucket))
		if bucket == nil {
			return nil
		}
		cursor := bucket.Cursor()
		for key, value := cursor.Last(); key != nil && len(entries) < limit; key, value = cursor.Prev() {
			var e Entry
			if err := json.Unmarshal(value, &e); err != nil {
				return fmt.Errorf("store: decode entry: %w", err)
			}
			if needle != "" && !matches(e, needle) {
				continue
			}
			entries = append(entries, e)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return entries, nil
}

func (s *bboltStore) Get(id int64) (Entry, error) {
	var e Entry
	if s == nil || s.db == nil {
		return e, errClosed
	}
	if id <= 0 {
		return e, ErrNotFound
	}
	err := s.db.View(func(tx *bolt.Tx) error {
		bucket := tx.Bucket([]byte(entriesBucket))
		if bucket == nil {
			return ErrNotFound
		}
		raw := bucket.Get(encodeID(uint64(id)))
		if raw == nil {
			return ErrNotFound
		}
		if err := json.Unmarshal(raw, &e); err != nil {
			return fmt.Errorf("store: decode entry %d: %w", id, err)
		}
		return nil
	})
	if err != nil {
		return Entry{}, err
	}
	return e, nil
}

func (s *bboltStore) Delete(id int64) error {
	if s == nil || s.db == nil {
		return errClosed
	}
	if id <= 0 {
		return ErrNotFound
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		bucket := tx.Bucket([]byte(entriesBucket))
		if bucket == nil {
			return nil
		}
		key := encodeID(uint64(id))
		if bucket.Get(key) == nil {
			// Deleting an already-removed entry is not an error.
			return nil
		}
		if err := bucket.Delete(key); err != nil {
			return fmt.Errorf("store: delete entry %d: %w", id, err)
		}
		return nil
	})
}

func (s *bboltStore) Clear() error {
	if s == nil || s.db == nil {
		return errClosed
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		if err := tx.DeleteBucket([]byte(entriesBucket)); err != nil && !errors.Is(err, bolt.ErrBucketNotFound) {
			return fmt.Errorf("store: drop entries bucket: %w", err)
		}
		if _, err := tx.CreateBucket([]byte(entriesBucket)); err != nil {
			return fmt.Errorf("store: recreate entries bucket: %w", err)
		}
		meta, err := tx.CreateBucketIfNotExists([]byte(metaBucket))
		if err != nil {
			return fmt.Errorf("store: recreate meta bucket: %w", err)
		}
		return meta.Put([]byte(nextIDKey), encodeID(1))
	})
}

func (s *bboltStore) Close() error {
	if s == nil {
		return nil
	}
	s.closeOnce.Do(func() {
		s.closeErr = s.db.Close()
	})
	return s.closeErr
}

func encodeID(id uint64) []byte {
	var key [8]byte
	binary.BigEndian.PutUint64(key[:], id)
	return key[:]
}

// matches reports whether needle (already lower-cased) occurs in the entry's
// text, preview or file paths.
func matches(e Entry, needle string) bool {
	if strings.Contains(strings.ToLower(e.Text), needle) {
		return true
	}
	if strings.Contains(strings.ToLower(e.Preview), needle) {
		return true
	}
	for _, file := range e.Files {
		if strings.Contains(strings.ToLower(file), needle) {
			return true
		}
	}
	return false
}

// previewFor builds a short single-line summary for list rows.
func previewFor(e Entry) string {
	switch e.Kind {
	case KindFiles:
		if len(e.Files) == 0 {
			return ""
		}
		return filepath.Base(e.Files[0])
	case KindImage:
		return "[image]"
	default:
		return previewText(e.Text)
	}
}

// previewText collapses whitespace and control characters, then trims the
// result to previewRunes runes, appending an ellipsis when truncated.
func previewText(text string) string {
	if text == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(min(len(text), previewRunes*4))
	count := 0
	lastSpace := true
	for _, r := range text {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			r = ' '
		}
		if r == ' ' {
			if lastSpace {
				continue
			}
		}
		if count == previewRunes {
			return strings.TrimSpace(b.String()) + "…"
		}
		b.WriteRune(r)
		count++
		lastSpace = r == ' '
	}
	return strings.TrimSpace(b.String())
}
