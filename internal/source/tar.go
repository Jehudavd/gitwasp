package source

import (
	"archive/tar"
	"compress/gzip"
	"errors"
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

	lower := strings.ToLower(strings.TrimSpace(archivePath))
	isGzip := strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz")
	return CollectTarReader(f, isGzip, archivePath, false)
}

type limitTracker struct {
	r         io.Reader
	remaining int64
	exceeded  bool
}

func (l *limitTracker) Read(p []byte) (int, error) {
	if l.remaining <= 0 {
		var probe [1]byte
		n, err := l.r.Read(probe[:])
		if n > 0 {
			l.exceeded = true
			return 0, io.EOF
		}
		return 0, err
	}
	if int64(len(p)) > l.remaining {
		p = p[:l.remaining]
	}
	n, err := l.r.Read(p)
	l.remaining -= int64(n)
	return n, err
}

// CollectTarReader inspects a tar (optionally gzip-compressed) stream purely in memory.
// When stripRoot is true (used for remote forge tarballs), a single top-level wrapper
// directory segment (such as owner-repo-sha/) is stripped after Zip Slip checks.
func CollectTarReader(r io.Reader, isGzip bool, label string, stripRoot bool) ([]model.FileEntry, int, ArchiveMeta, error) {
	reader := r
	if isGzip {
		gz, err := gzip.NewReader(r)
		if err != nil {
			return nil, 0, ArchiveMeta{}, fmt.Errorf("opening gzip stream %q: %w", label, err)
		}
		defer gz.Close()
		reader = gz
	}

	// Cap total decompressed stream read to 4x MaxArchiveReadBytes (128 MiB) against gzip bombs.
	streamCap := int64(MaxArchiveReadBytes * 4)
	tracker := &limitTracker{r: reader, remaining: streamCap}
	tr := tar.NewReader(tracker)

	files := make([]model.FileEntry, 0)
	skipped := 0
	var meta ArchiveMeta
	var totalRead int64

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			if tracker.exceeded && !meta.Truncated {
				meta.Truncated = true
				meta.TruncateReason = "decompressed archive stream reached 128 MiB safety cap"
			}
			break
		}
		if err != nil {
			if tracker.exceeded && (errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF)) {
				meta.Truncated = true
				meta.TruncateReason = "decompressed archive stream reached 128 MiB safety cap"
				break
			}
			return nil, skipped, meta, fmt.Errorf("reading tar archive %q: %w", label, err)
		}

		// Ignore GNU/PAX metadata headers (e.g., pax_global_header emitted by git archive / GitHub tarballs).
		if hdr.Typeflag == tar.TypeXGlobalHeader || hdr.Typeflag == tar.TypeXHeader {
			continue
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

		if stripRoot {
			slashIdx := strings.IndexByte(norm, '/')
			if slashIdx < 0 {
				if hdr.Typeflag == tar.TypeDir {
					if meta.RootDir == "" {
						meta.RootDir = norm
					}
					continue
				}
			} else {
				if meta.RootDir == "" {
					meta.RootDir = norm[:slashIdx]
				}
				norm = norm[slashIdx+1:]
				if norm == "." || norm == "" {
					continue
				}
			}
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
			if !meta.Truncated {
				meta.Truncated = true
				meta.TruncateReason = fmt.Sprintf("reached maximum collected target file limit (%d files)", MaxFiles)
			}
			continue
		}
		if hdr.Size > MaxFileSize {
			skipped++
			continue
		}

		data, ok, err := readBoundedTextReader(tr, MaxFileSize)
		if err != nil || !ok {
			if tracker.exceeded {
				meta.Truncated = true
				meta.TruncateReason = "decompressed archive stream reached 128 MiB safety cap"
				break
			}
			skipped++
			continue
		}
		if totalRead+int64(len(data)) > MaxArchiveReadBytes {
			skipped++
			if !meta.Truncated {
				meta.Truncated = true
				meta.TruncateReason = "reached maximum collected text payload limit (32 MiB)"
			}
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
