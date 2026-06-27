package logstore

import (
	"encoding/json"
	"os"
	"sync"
	"time"
)

type Entry struct {
	Time       time.Time `json:"time"`
	Client     string    `json:"client"`
	Name       string    `json:"name"`
	Type       string    `json:"type"`
	Action     string    `json:"action"`
	Rule       string    `json:"rule,omitempty"`
	RCode      string    `json:"rcode"`
	DurationMS int64     `json:"duration_ms"`
	CacheHit   bool      `json:"cache_hit"`
}

type Store struct {
	mu   sync.Mutex
	file *os.File
	enc  *json.Encoder
}

func New(path string) (*Store, error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, err
	}
	return &Store{file: f, enc: json.NewEncoder(f)}, nil
}

func (s *Store) Write(entry Entry) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.enc.Encode(entry)
}

func (s *Store) Close() error {
	if s == nil || s.file == nil {
		return nil
	}
	return s.file.Close()
}
