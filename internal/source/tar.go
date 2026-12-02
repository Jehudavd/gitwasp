package source

import (
	"archive/tar"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path"
	"strings"

	"github.com/Jehudavd/gitwasp/internal/model"
)

// IsTarArchive reports whether p has a .tar, .tar.gz, or .tgz extension.
func IsTarArchive(p string) bool {
	lower := strings.ToLower(strings.TrimSpace(p))
	return strings.HasSuffix(lower, ".tar.gz") ||
		strings.HasSuffix(lower, ".tgz") ||
		strings.HasSuffix(lower, ".tar")
}

// CollectTar inspects entries inside a .tar, .tar.gz, or .tgz archive purely in
// memory without extracting files to disk, guarding against gzip bombs, symlinks, and path traversal.
func CollectTar(archivePath string) ([]model.FileEntry, int, ArchiveMeta, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return nil, 0, ArchiveMeta{}, fmt.Errorf("opening tar archive %q: %w", archivePath, err)
	}
	defer f.Close()

	var reader io.Reader = f
	lower := strings.ToLower(strings.TrimSpace(archivePath))
	if strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return nil, 0, ArchiveMeta{}, fmt.Errorf("opening gzip stream %q: %w", archivePath, err)
		}
		defer gz.Close()
		reader = gz
	}

	// Cap total decompressed stream read to 4x MaxArchiveReadBytes (128 MiB) against gzip bombs.
	tr := tar.NewReader(io.LimitReader(reader, MaxArchiveReadBytes*4))

	files := make([]model.FileEntry, 0)
	skipped := 0
	var meta ArchiveMeta
	var totalRead int64

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, skipped, meta, fmt.Errorf("reading tar archive %q: %w", archivePath, err)
		}

		rawSlash := strings.ReplaceAll(hdr.Name, `\`, "/")
		if isZipSlipPath(rawSlash) {
			meta.HasZipSlip = true
			if len(meta.ZipSlipPaths) < 5 {
				meta.ZipSlipPaths = append(meta.ZipSlipPaths, hdr.Name)
			}
			skipped++
			continue
		}

		norm := path.Clean(strings.TrimSuffix(rawSlash, "/"))
		if norm == "." || norm == "" {
			continue
		}

		if hasGitSegment(norm) {
			meta.HasEmbeddedGit = true
			if len(meta.EmbeddedGitPaths) < 5 {
				meta.EmbeddedGitPaths = append(meta.EmbeddedGitPaths, norm)
			}
		}

		if hdr.Typeflag == tar.TypeDir {
			continue
		}
		if hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink {
			skipped++
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}

		if IsSkippedPath(norm) || !IsTargetFile(norm) {
			continue
		}
		if len(files) >= MaxFiles {
			skipped++
			continue
		}
		if hdr.Size > MaxFileSize {
			skipped++
			continue
		}

		data, ok, err := readBoundedTextReader(tr, MaxFileSize)
		if err != nil || !ok {
			skipped++
			continue
		}
		if totalRead+int64(len(data)) > MaxArchiveReadBytes {
			skipped++
			continue
		}
		totalRead += int64(len(data))

		files = append(files, model.FileEntry{
			Path:    norm,
			Content: data,
			Size:    int64(len(data)),
		})
	}

	return files, skipped, meta, nil
}
