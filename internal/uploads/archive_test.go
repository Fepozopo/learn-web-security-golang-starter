package uploads

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// archiveTestKeyring provides reversible test payloads without relying on encryption internals.
type archiveTestKeyring struct{}

// Encrypt encodes document contents for archive tests.
func (archiveTestKeyring) Encrypt(contents []byte) (string, error) {
	return base64.StdEncoding.EncodeToString(contents), nil
}

// Decrypt decodes payloads produced by the archive test keyring.
func (archiveTestKeyring) Decrypt(payload string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(payload)
}

// TestIsInsideDirectory checks strict lexical containment, including sibling prefixes.
func TestIsInsideDirectory(t *testing.T) {
	tests := []struct {
		name, directory, candidate string
		want                       bool
	}{
		{"child", "root", "root/file", true},
		{"nested", "root", "root/sub/file", true},
		{"dot-dot prefix in name", "root", "root/..file", true},
		{"root", "root", "root", false},
		{"parent", "root/sub", "root", false},
		{"outside", "root", "other/file", false},
		{"sibling prefix", "root", "root-other/file", false},
		{"relative path error", "root", "/absolute/file", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isInsideDirectory(tt.directory, tt.candidate); got != tt.want {
				t.Errorf("isInsideDirectory(%q, %q) = %t, want %t", tt.directory, tt.candidate, got, tt.want)
			}
		})
	}
}

// TestExtractTaxDocumentArchiveRejectsUnsafeEntries checks that no entries are written
// when a later entry violates the archive path policy.
func TestExtractTaxDocumentArchiveRejectsUnsafeEntries(t *testing.T) {
	tests := []struct {
		name, entry string
		mode        os.FileMode
	}{
		{"absolute", "/outside.txt", 0},
		{"backslash", `folder\outside.txt`, 0},
		{"traversal", "../outside.txt", 0},
		{"root", "folder/..", 0},
		{"symlink", "link", os.ModeSymlink | 0o777},
		{"ignored traversal", "__MACOSX/../../outside.txt", 0},
		{"ignored symlink", ".DS_Store", os.ModeSymlink | 0o777},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var contents bytes.Buffer
			writer := zip.NewWriter(&contents)
			for _, header := range []*zip.FileHeader{{Name: "valid.pdf"}, {Name: tt.entry}} {
				if header.Name == tt.entry {
					header.SetMode(tt.mode)
				}
				entry, err := writer.CreateHeader(header)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := entry.Write([]byte("%PDF-contents")); err != nil {
					t.Fatal(err)
				}
			}
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
			directory := t.TempDir()
			_, err := ExtractTaxDocumentArchive(archiveTestKeyring{}, contents.Bytes(), directory)
			var archiveErr *ArchiveImportError
			if !errors.As(err, &archiveErr) || archiveErr.StatusCode != 400 {
				t.Fatalf("entry %q: error = %v, want ArchiveImportError with status 400", tt.entry, err)
			}
			entries, err := os.ReadDir(directory)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 0 {
				t.Errorf("entry %q: extraction directory contains %v, want no files", tt.entry, entries)
			}
		})
	}
}

// TestExtractTaxDocumentArchiveRejectsUnsupportedDocument checks that validation precedes all writes.
func TestExtractTaxDocumentArchiveRejectsUnsupportedDocument(t *testing.T) {
	var contents bytes.Buffer
	writer := zip.NewWriter(&contents)
	for _, item := range []struct{ name, body string }{
		{"valid.pdf", "%PDF-valid"},
		{"invalid.pdf", "not a PDF"},
	} {
		entry, err := writer.Create(item.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Write([]byte(item.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	_, err := ExtractTaxDocumentArchive(archiveTestKeyring{}, contents.Bytes(), directory)
	var archiveErr *ArchiveImportError
	if !errors.As(err, &archiveErr) || archiveErr.StatusCode != 400 || archiveErr.Message != "Archive contains an unsupported document type." {
		t.Fatalf("unsupported document: error = %v, want unsupported document ArchiveImportError with status 400", err)
	}
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != 0 {
		t.Errorf("unsupported document: directory entries = %v, error = %v; want no entries and no error", entries, err)
	}
}

// TestExtractTaxDocumentArchiveAcceptsNestedEntry checks that a safe document is extracted.
func TestExtractTaxDocumentArchiveAcceptsNestedEntry(t *testing.T) {
	var contents bytes.Buffer
	writer := zip.NewWriter(&contents)
	entry, err := writer.Create("nested/document.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := entry.Write([]byte("%PDF-document")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	archive, err := ExtractTaxDocumentArchive(archiveTestKeyring{}, contents.Bytes(), t.TempDir())
	if err != nil {
		t.Fatalf("extract safe archive: %v", err)
	}
	if len(archive.Documents) != 1 {
		t.Fatalf("got %d documents, want 1", len(archive.Documents))
	}
	if got := archive.Documents[0].ContentType; got != "application/pdf" {
		t.Errorf("document.txt content type = %q, want application/pdf", got)
	}
	path := filepath.Join(archive.ImportDirectory, "nested", "document.txt.enc")
	if archive.Documents[0].StoragePath != path {
		t.Errorf("storage path = %q, want %q", archive.Documents[0].StoragePath, path)
	}
	got, err := ReadDocument(path, archiveTestKeyring{})
	if err != nil || string(got) != "%PDF-document" {
		t.Errorf("read %q: got %q and error %v, want %q and no error", path, got, err, "%PDF-document")
	}
}
