package store

// Open returns the bbolt-backed store rooted at dir, creating history.db
// (0600) and the 0700 directory when they do not exist yet.
func Open(dir string) (Store, error) { return openBbolt(dir) }
