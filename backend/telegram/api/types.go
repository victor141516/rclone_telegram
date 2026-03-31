// Package api provides types used by the Telegram backend.
package api

import (
	"encoding/json"
	"fmt"
	"time"
)

// FileMetadata stores rclone metadata in message captions.
//
// This is serialized as JSON and stored in the message text/caption
// alongside the uploaded document. It preserves the virtual directory
// path, modification time, and optional hash for each file.
type FileMetadata struct {
	Path    string `json:"path"`              // Full rclone path (e.g. "dir/subdir/file.txt")
	ModTime int64  `json:"modtime"`           // Unix timestamp in seconds
	SHA256  string `json:"sha256,omitempty"`  // SHA-256 hash
	MD5     string `json:"md5,omitempty"`     // MD5 hash (for backward compatibility)
	Size    int64  `json:"size"`              // File size in bytes
}

// MetadataPrefix is the prefix used to identify rclone metadata in message text.
const MetadataPrefix = "rclone:"

// EncodeMetadata serializes FileMetadata to a string for message captions.
func EncodeMetadata(m *FileMetadata) string {
	data, _ := json.Marshal(m)
	return MetadataPrefix + string(data)
}

// DecodeMetadata parses a message caption to extract FileMetadata.
// Returns nil if the caption does not contain rclone metadata.
func DecodeMetadata(caption string) *FileMetadata {
	if len(caption) <= len(MetadataPrefix) {
		return nil
	}
	if caption[:len(MetadataPrefix)] != MetadataPrefix {
		return nil
	}
	var m FileMetadata
	if err := json.Unmarshal([]byte(caption[len(MetadataPrefix):]), &m); err != nil {
		return nil
	}
	return &m
}

// GetModTime returns the modification time from the metadata.
func (m *FileMetadata) GetModTime() time.Time {
	return time.Unix(m.ModTime, 0)
}

// SetModTime sets the modification time in the metadata.
func (m *FileMetadata) SetModTime(t time.Time) {
	m.ModTime = t.Unix()
}

// ChannelInfo represents a Telegram channel used as a bucket.
type ChannelInfo struct {
	ID         int64  `json:"id"`
	AccessHash int64  `json:"access_hash"`
	Title      string `json:"title"`
	Username   string `json:"username,omitempty"`
}

// Error represents a Telegram API error.
type Error struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// Error satisfies the error interface.
func (e *Error) Error() string {
	return fmt.Sprintf("telegram: %s (%d)", e.Message, e.Code)
}
