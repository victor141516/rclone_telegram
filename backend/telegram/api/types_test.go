package api

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEncodeDecodeMetadata(t *testing.T) {
	tests := []struct {
		name     string
		input    *FileMetadata
		expected string // Expected prefix and JSON structure
	}{
		{
			name: "Basic file",
			input: &FileMetadata{
				Path:    "test/file.txt",
				ModTime: 1672531200, // 2023-01-01 00:00:00 UTC
				Size:    1024,
			},
			expected: `rclone:{"path":"test/file.txt","modtime":1672531200,"size":1024}`,
		},
		{
			name: "With Hashes",
			input: &FileMetadata{
				Path:    "large_video.mp4",
				ModTime: 1672531200,
				Size:    10485760,
				SHA256:  "abcdef1234567890",
				MD5:     "1234567890abcdef",
			},
			expected: `rclone:{"path":"large_video.mp4","modtime":1672531200,"sha256":"abcdef1234567890","md5":"1234567890abcdef","size":10485760}`,
		},
		{
			name: "Empty Path",
			input: &FileMetadata{
				Path:    "",
				ModTime: 0,
				Size:    0,
			},
			expected: `rclone:{"path":"","modtime":0,"size":0}`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// Test Encoding
			encoded := EncodeMetadata(tc.input)
			assert.Equal(t, tc.expected, encoded, "Encoded string should match exactly")

			// Test Decoding back
			decoded := DecodeMetadata(encoded)
			require.NotNil(t, decoded, "Decoded metadata should not be nil")
			
			assert.Equal(t, tc.input.Path, decoded.Path)
			assert.Equal(t, tc.input.ModTime, decoded.ModTime)
			assert.Equal(t, tc.input.Size, decoded.Size)
			assert.Equal(t, tc.input.SHA256, decoded.SHA256)
			assert.Equal(t, tc.input.MD5, decoded.MD5)
		})
	}
}

func TestDecodeMetadata_Invalid(t *testing.T) {
	tests := []struct {
		name    string
		caption string
	}{
		{
			name:    "Empty String",
			caption: "",
		},
		{
			name:    "Missing Prefix",
			caption: `{"path":"test.txt","modtime":1672531200,"size":1024}`,
		},
		{
			name:    "Wrong Prefix",
			caption: `rcl0ne:{"path":"test.txt"}`,
		},
		{
			name:    "Prefix Only",
			caption: "rclone:",
		},
		{
			name:    "Invalid JSON",
			caption: `rclone:{"path":"test.txt", broken json}`,
		},
		{
			name:    "Standard Telegram Caption",
			caption: "Here is the video you asked for!",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			decoded := DecodeMetadata(tc.caption)
			assert.Nil(t, decoded, "Invalid metadata should return nil")
		})
	}
}

func TestFileMetadataTimeConversion(t *testing.T) {
	expectedTime := time.Date(2023, 1, 1, 0, 0, 0, 0, time.UTC)
	meta := &FileMetadata{}
	
	meta.SetModTime(expectedTime)
	assert.Equal(t, expectedTime.Unix(), meta.ModTime, "SetModTime should set correct integer")
	
	retrievedTime := meta.GetModTime()
	assert.Equal(t, expectedTime.Unix(), retrievedTime.Unix(), "GetModTime should return identical time")
}
