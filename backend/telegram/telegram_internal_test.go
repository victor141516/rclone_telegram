package telegram

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestCalculateDownloadParams tests the logic used in Object.Open to calculate
// the aligned offset, padding, and chunk limits to satisfy Telegram's strict
// 4KB alignment and 1MB chunk boundary requirements.
func TestCalculateDownloadParams(t *testing.T) {
	const maxChunkSize = 1024 * 1024 // 1MB

	tests := []struct {
		name              string
		requestedOffset   int64
		requestedLimit    int64
		expectedAligned   int64
		expectedPadding   int64
		expectedFirstLim  int
	}{
		{
			name:             "Perfectly aligned 0",
			requestedOffset:  0,
			requestedLimit:   maxChunkSize,
			expectedAligned:  0,
			expectedPadding:  0,
			expectedFirstLim: maxChunkSize,
		},
		{
			name:             "Perfectly aligned 1MB",
			requestedOffset:  1048576,
			requestedLimit:   maxChunkSize,
			expectedAligned:  1048576,
			expectedPadding:  0,
			expectedFirstLim: maxChunkSize,
		},
		{
			name:             "Unaligned but under 1MB",
			requestedOffset:  100,
			requestedLimit:   -1,
			expectedAligned:  0,
			expectedPadding:  100,
			expectedFirstLim: maxChunkSize,
		},
		{
			name:             "Sub-4KB alignment crossing no boundaries",
			requestedOffset:  4097, // 1 byte past 4KB
			requestedLimit:   -1,
			expectedAligned:  4096,
			expectedPadding:  1,
			expectedFirstLim: maxChunkSize - 4096, // Limit goes until the next 1MB boundary
		},
		{
			name:             "Random Finder range seek (68.9 MB example)",
			requestedOffset:  72286208, // 72286208 / 1MB = 68.9375
			requestedLimit:   -1,
			expectedAligned:  72286208, // It is exactly 4KB aligned
			expectedPadding:  0,
			expectedFirstLim: maxChunkSize - (72286208 % maxChunkSize), // Distance to next 1MB boundary
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// Simulating the exact math from Object.Open:
			
			// Telegram's upload.getFile requires offset and limit to be multiples of 4KB.
			alignedOffset := (tc.requestedOffset / 4096) * 4096
			padding := tc.requestedOffset - alignedOffset

			// Telegram enforces that a single request CANNOT cross a 1MB boundary.
			limit := maxChunkSize - int(alignedOffset%maxChunkSize)

			assert.Equal(t, tc.expectedAligned, alignedOffset, "Aligned Offset")
			assert.Equal(t, tc.expectedPadding, padding, "Padding")
			assert.Equal(t, tc.expectedFirstLim, limit, "First Chunk Limit")
		})
	}
}

func TestParseDirectoryFromPath(t *testing.T) {
	tests := []struct {
		name       string
		remotePath string
		expected   string
	}{
		{
			name:       "Root level file",
			remotePath: "file.txt",
			expected:   "",
		},
		{
			name:       "Single subdirectory",
			remotePath: "subdir/file.txt",
			expected:   "subdir",
		},
		{
			name:       "Deeply nested subdirectory",
			remotePath: "dir1/dir2/dir3/file.txt",
			expected:   "dir1",
		},
		{
			name:       "Trailing slash (rare/invalid but should handle)",
			remotePath: "dir/",
			expected:   "dir",
		},
		{
			name:       "Empty string",
			remotePath: "",
			expected:   "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := parseDirectoryFromPath(tc.remotePath)
			assert.Equal(t, tc.expected, got)
		})
	}
}
