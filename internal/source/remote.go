package source

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"

	"github.com/Jehudavd/gitwasp/internal/model"
)

const (
	// ProviderGitHub identifies GitHub repositories (github.com).
	ProviderGitHub = "github"
	// ProviderGitLab identifies GitLab repositories (gitlab.com).
	ProviderGitLab = "gitlab"
	// ProviderCodeberg identifies Codeberg repositories (codeberg.org).
	ProviderCodeberg = "codeberg"

	defaultGitLabAPIBase   = "https://gitlab.com"
	defaultCodebergAPIBase = "https://codeberg.org"

	// MaxRemoteTarballBytes caps the compressed tarball downloaded into memory (32 MiB).
	MaxRemoteTarballBytes = 32 * 1024 * 1024

	// RemoteModeTarball streams a repository archive into memory (1 API call on GitHub/GitLab).
	RemoteModeTarball = "tarball"
	// RemoteModeAPI uses GitHub's REST tree+blob endpoints (legacy prioritized scan).
	RemoteModeAPI = "api"
)

var errTarballTooLarge = errors.New("remote tarball exceeded compressed size limit")

// RemoteRepo identifies a parsed repository hosted on GitHub, GitLab, or Codeberg.
type RemoteRepo struct {
	Provider  string
	Host      string
	Namespace string
	Owner     string
	Repo      string
	Ref       string
	CloneURL  string
}

// RemoteOptions configures remote pre-clone scanning across supported Git forges.
type RemoteOptions struct {
	APIBaseURL      string
	Token           string
	Ref             string
	HTTPClient      *http.Client
	Concurrency     int
	MaxRemoteFiles  int
	MaxTarballBytes int64
	Mode            string
}

// RemoteResult holds collected files and metadata from a remote pre-clone scan.
type RemoteResult struct {
	Files   []model.FileEntry
	Skipped int
	Ref     string
	Mode    string
	Archive ArchiveMeta
	Notices []string
}

// ParseRemoteTarget parses HTTPS, HTTP, SSH, or GitHub owner/repo shorthand into a RemoteRepo.
// Supported hosts are github.com, gitlab.com, and codeberg.org.
func ParseRemoteTarget(raw string) (RemoteRepo, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return RemoteRepo{}, fmt.Errorf("empty repository target")
	}
	if strings.ContainsAny(trimmed, "\r\n\x00") || strings.HasPrefix(trimmed, "-") {
		return RemoteRepo{}, fmt.Errorf("invalid repository target %q", raw)
	}

	var host, pathPart string
	isURL := false
	switch {
	case strings.HasPrefix(strings.ToLower(trimmed), "git@"):
		rest := trimmed[4:]
		colon := strings.IndexByte(rest, ':')
		if colon < 0 {
			return RemoteRepo{}, fmt.Errorf("invalid SSH git URL %q", raw)
		}
		host = strings.ToLower(rest[:colon])
		pathPart = strings.Trim(rest[colon+1:], "/")

	case strings.Contains(trimmed, "://"):
		isURL = true
		u, err := url.Parse(trimmed)
		if err != nil {
			return RemoteRepo{}, fmt.Errorf("invalid repository URL %q: %w", raw, err)
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "https" && scheme != "http" && scheme != "ssh" {
			return RemoteRepo{}, fmt.Errorf("unsupported URL scheme %q", u.Scheme)
		}
		host = strings.ToLower(u.Hostname())
		pathPart = strings.Trim(u.Path, "/")

	default:
		host = "github.com"
		pathPart = strings.Trim(trimmed, "/")
	}

	switch host {
	case "github.com":
		return parseGitHubParts(raw, pathPart, isURL)
	case "gitlab.com":
		return parseGitLabParts(raw, pathPart, isURL)
	case "codeberg.org":
		return parseCodebergParts(raw, pathPart, isURL)
	default:
		return RemoteRepo{}, fmt.Errorf("unsupported remote host %q: gitwasp supports github.com, gitlab.com, and codeberg.org", host)
	}
}

func parseGitHubParts(raw, pathPart string, isURL bool) (RemoteRepo, error) {
	parts := strings.Split(pathPart, "/")
	var owner, repo, ref string
	if isURL {
		if len(parts) < 2 {
			return RemoteRepo{}, fmt.Errorf("invalid GitHub URL %q: expected https://github.com/<owner>/<repo>", raw)
		}
		owner = parts[0]
		repo = strings.TrimSuffix(parts[1], ".git")
		if len(parts) >= 4 && parts[2] == "tree" {
			ref = strings.Join(parts[3:], "/")
		} else if len(parts) > 2 {
			return RemoteRepo{}, fmt.Errorf("unsupported GitHub URL path %q: pass repository root or /tree/<ref>", raw)
		}
	} else {
		if len(parts) != 2 {
			return RemoteRepo{}, fmt.Errorf("invalid GitHub target %q: expected owner/repo or https://github.com/owner/repo", raw)
		}
		owner = parts[0]
		repo = strings.TrimSuffix(parts[1], ".git")
	}

	if !isValidGitHubSegment(owner) || !isValidGitHubSegment(repo) {
		return RemoteRepo{}, fmt.Errorf("invalid GitHub owner or repository name in %q", raw)
	}

	return RemoteRepo{
		Provider:  ProviderGitHub,
		Host:      "github.com",
		Namespace: owner,
		Owner:     owner,
		Repo:      repo,
		Ref:       ref,
		CloneURL:  fmt.Sprintf("https://github.com/%s/%s.git", owner, repo),
	}, nil
}

func parseGitLabParts(raw, pathPart string, isURL bool) (RemoteRepo, error) {
	if pathPart == "" {
		return RemoteRepo{}, fmt.Errorf("invalid GitLab URL %q: expected https://gitlab.com/<group>/<repo>", raw)
	}
	var ref string
	repoPath := pathPart
	if isURL {
		if idx := strings.Index(pathPart, "/-/"); idx >= 0 {
			rest := pathPart[idx+3:]
			repoPath = pathPart[:idx]
			if strings.HasPrefix(rest, "tree/") {
				ref = strings.TrimPrefix(rest, "tree/")
			} else {
				return RemoteRepo{}, fmt.Errorf("unsupported GitLab URL path %q: pass repository root or /-/tree/<ref>", raw)
			}
		}
	}
	parts := strings.Split(strings.Trim(repoPath, "/"), "/")
	if len(parts) < 2 {
		return RemoteRepo{}, fmt.Errorf("invalid GitLab target %q: expected https://gitlab.com/<group>/<repo>", raw)
	}
	parts[len(parts)-1] = strings.TrimSuffix(parts[len(parts)-1], ".git")
	for _, seg := range parts {
		if !isValidGitHubSegment(seg) {
			return RemoteRepo{}, fmt.Errorf("invalid GitLab namespace or repository segment in %q", raw)
		}
	}
	namespace := strings.Join(parts[:len(parts)-1], "/")
	repo := parts[len(parts)-1]
	return RemoteRepo{
		Provider:  ProviderGitLab,
		Host:      "gitlab.com",
		Namespace: namespace,
		Owner:     parts[0],
		Repo:      repo,
		Ref:       ref,
		CloneURL:  fmt.Sprintf("https://gitlab.com/%s/%s.git", namespace, repo),
	}, nil
}

func parseCodebergParts(raw, pathPart string, isURL bool) (RemoteRepo, error) {
	parts := strings.Split(pathPart, "/")
	var owner, repo, ref string
	if isURL {
		if len(parts) < 2 {
			return RemoteRepo{}, fmt.Errorf("invalid Codeberg URL %q: expected https://codeberg.org/<owner>/<repo>", raw)
		}
		owner = parts[0]
		repo = strings.TrimSuffix(parts[1], ".git")
		if len(parts) >= 5 && parts[2] == "src" && (parts[3] == "branch" || parts[3] == "tag" || parts[3] == "commit") {
			ref = strings.Join(parts[4:], "/")
		} else if len(parts) > 2 {
			return RemoteRepo{}, fmt.Errorf("unsupported Codeberg URL path %q: pass repository root or /src/branch/<ref>", raw)
		}
	} else {
		if len(parts) != 2 {
			return RemoteRepo{}, fmt.Errorf("invalid Codeberg SSH path in %q", raw)
		}
		owner = parts[0]
		repo = strings.TrimSuffix(parts[1], ".git")
	}

	if !isValidGitHubSegment(owner) || !isValidGitHubSegment(repo) {
		return RemoteRepo{}, fmt.Errorf("invalid Codeberg owner or repository name in %q", raw)
	}

	return RemoteRepo{
		Provider:  ProviderCodeberg,
		Host:      "codeberg.org",
		Namespace: owner,
		Owner:     owner,
		Repo:      repo,
		Ref:       ref,
		CloneURL:  fmt.Sprintf("https://codeberg.org/%s/%s.git", owner, repo),
	}, nil
}

// ParseRemoteMode validates a remote scan mode string ("", "tarball", or "api").
func ParseRemoteMode(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", RemoteModeTarball:
		return RemoteModeTarball, nil
	case RemoteModeAPI:
		return RemoteModeAPI, nil
	default:
		return "", fmt.Errorf("invalid remote mode %q: expected tarball or api", raw)
	}
}

// CollectRemote inspects a remote Git repository without cloning or writing to local disk.
// By default it streams a compressed tarball into memory (1 API request on GitHub and GitLab)
// and automatically falls back to GitHub's tree+blob API if the tarball exceeds MaxTarballBytes.
func CollectRemote(ctx context.Context, repo RemoteRepo, opts RemoteOptions) (RemoteResult, error) {
	mode, err := ParseRemoteMode(opts.Mode)
	if err != nil {
		return RemoteResult{}, err
	}
	if mode == RemoteModeAPI {
		if repo.Provider != ProviderGitHub {
			return RemoteResult{}, fmt.Errorf("--remote-mode api is only supported for GitHub repositories; use tarball mode")
		}
		ghRepo := GitHubRepo{
			Owner:    repo.Owner,
			Repo:     repo.Repo,
			Ref:      repo.Ref,
			CloneURL: repo.CloneURL,
		}
		files, skipped, resolvedRef, notices, err := collectGitHubDetailed(ctx, ghRepo, GitHubOptions{
			APIBaseURL:     opts.APIBaseURL,
			Token:          opts.Token,
			Ref:            opts.Ref,
			HTTPClient:     opts.HTTPClient,
			Concurrency:    opts.Concurrency,
			MaxRemoteFiles: opts.MaxRemoteFiles,
		})
		if err != nil {
			return RemoteResult{}, err
		}
		return RemoteResult{
			Files:   files,
			Skipped: skipped,
			Ref:     resolvedRef,
			Mode:    fmt.Sprintf("remote GitHub API (zero local write, ref: %s)", resolvedRef),
			Notices: notices,
		}, nil
	}

	token := resolveRemoteToken(repo.Provider, opts.Token)
	client := safeRedirectClient(opts.HTTPClient)
	maxTarBytes := opts.MaxTarballBytes
	if maxTarBytes <= 0 {
		maxTarBytes = MaxRemoteTarballBytes
	}
	ref := strings.TrimSpace(opts.Ref)
	if ref == "" {
		ref = strings.TrimSpace(repo.Ref)
	}

	switch repo.Provider {
	case ProviderGitHub:
		res, err := collectGitHubTarball(ctx, client, repo, opts.APIBaseURL, token, ref, maxTarBytes)
		if errors.Is(err, errTarballTooLarge) {
			ghRepo := GitHubRepo{
				Owner:    repo.Owner,
				Repo:     repo.Repo,
				Ref:      repo.Ref,
				CloneURL: repo.CloneURL,
			}
			files, skipped, resolvedRef, notices, fbErr := collectGitHubDetailed(ctx, ghRepo, GitHubOptions{
				APIBaseURL:     opts.APIBaseURL,
				Token:          opts.Token,
				Ref:            opts.Ref,
				HTTPClient:     opts.HTTPClient,
				Concurrency:    opts.Concurrency,
				MaxRemoteFiles: opts.MaxRemoteFiles,
			})
			if fbErr != nil {
				return RemoteResult{}, fbErr
			}
			fallbackMsg := fmt.Sprintf("Remote tarball exceeded %d MiB safety cap; fell back to GitHub API tree scan", maxTarBytes/(1024*1024))
			allNotices := append([]string{fallbackMsg}, notices...)
			return RemoteResult{
				Files:   files,
				Skipped: skipped,
				Ref:     resolvedRef,
				Mode:    fmt.Sprintf("remote GitHub API (tarball fallback, ref: %s)", resolvedRef),
				Notices: allNotices,
			}, nil
		}
		return res, err

	case ProviderGitLab:
		return collectGitLabTarball(ctx, client, repo, opts.APIBaseURL, token, ref, maxTarBytes)

	case ProviderCodeberg:
		return collectCodebergTarball(ctx, client, repo, opts.APIBaseURL, token, ref, maxTarBytes)

	default:
		return RemoteResult{}, fmt.Errorf("unsupported remote provider %q", repo.Provider)
	}
}

func collectGitHubTarball(ctx context.Context, client *http.Client, repo RemoteRepo, apiBase, token, ref string, maxTarBytes int64) (RemoteResult, error) {
	base := strings.TrimRight(apiBase, "/")
	if base == "" {
		base = defaultGitHubAPIBase
	}
	endpoint := fmt.Sprintf("%s/repos/%s/%s/tarball", base, url.PathEscape(repo.Owner), url.PathEscape(repo.Repo))
	if ref != "" {
		endpoint += "/" + escapeRefPath(ref)
	}
	headers := map[string]string{
		"Accept":               "application/vnd.github+json",
		"X-GitHub-Api-Version": "2022-11-28",
	}
	if token != "" {
		headers["Authorization"] = "Bearer " + token
	}
	files, skipped, meta, resolvedRef, err := fetchAndScanTarball(ctx, client, endpoint, headers, repo, ref, maxTarBytes, "GITHUB_TOKEN")
	if err != nil {
		return RemoteResult{}, err
	}
	var notices []string
	if meta.Truncated && meta.TruncateReason != "" {
		notices = append(notices, "Remote tarball scan truncated: "+meta.TruncateReason)
	}
	return RemoteResult{
		Files:   files,
		Skipped: skipped,
		Ref:     resolvedRef,
		Mode:    fmt.Sprintf("remote GitHub tarball (zero local write, ref: %s)", resolvedRef),
		Archive: meta,
		Notices: notices,
	}, nil
}

func collectGitLabTarball(ctx context.Context, client *http.Client, repo RemoteRepo, apiBase, token, ref string, maxTarBytes int64) (RemoteResult, error) {
	base := strings.TrimRight(apiBase, "/")
	if base == "" {
		base = defaultGitLabAPIBase
	}
	projectPath := repo.Namespace + "/" + repo.Repo
	endpoint := fmt.Sprintf("%s/api/v4/projects/%s/repository/archive.tar.gz", base, url.PathEscape(projectPath))
	if ref != "" {
		endpoint += "?sha=" + url.QueryEscape(ref)
	}
	headers := map[string]string{}
	if token != "" {
		headers["PRIVATE-TOKEN"] = token
	}
	files, skipped, meta, resolvedRef, err := fetchAndScanTarball(ctx, client, endpoint, headers, repo, ref, maxTarBytes, "GITLAB_TOKEN")
	if err != nil {
		return RemoteResult{}, err
	}
	var notices []string
	if meta.Truncated && meta.TruncateReason != "" {
		notices = append(notices, "Remote tarball scan truncated: "+meta.TruncateReason)
	}
	return RemoteResult{
		Files:   files,
		Skipped: skipped,
		Ref:     resolvedRef,
		Mode:    fmt.Sprintf("remote GitLab tarball (zero local write, ref: %s)", resolvedRef),
		Archive: meta,
		Notices: notices,
	}, nil
}

func collectCodebergTarball(ctx context.Context, client *http.Client, repo RemoteRepo, apiBase, token, ref string, maxTarBytes int64) (RemoteResult, error) {
	base := strings.TrimRight(apiBase, "/")
	if base == "" {
		base = defaultCodebergAPIBase
	}
	headers := map[string]string{}
	if token != "" {
		headers["Authorization"] = "token " + token
	}

	resolvedRef := ref
	if resolvedRef == "" {
		metaURL := fmt.Sprintf("%s/api/v1/repos/%s/%s", base, url.PathEscape(repo.Owner), url.PathEscape(repo.Repo))
		var meta struct {
			DefaultBranch string `json:"default_branch"`
		}
		if err := fetchRemoteJSON(ctx, client, metaURL, headers, repo, "", "CODEBERG_TOKEN", &meta); err != nil {
			return RemoteResult{}, err
		}
		if strings.TrimSpace(meta.DefaultBranch) == "" {
			return RemoteResult{}, fmt.Errorf("Codeberg API did not return a default branch for %s/%s", repo.Owner, repo.Repo)
		}
		resolvedRef = meta.DefaultBranch
	}

	endpoint := fmt.Sprintf("%s/api/v1/repos/%s/%s/archive/%s.tar.gz",
		base, url.PathEscape(repo.Owner), url.PathEscape(repo.Repo), escapeRefPath(resolvedRef))
	files, skipped, archiveMeta, finalRef, err := fetchAndScanTarball(ctx, client, endpoint, headers, repo, resolvedRef, maxTarBytes, "CODEBERG_TOKEN")
	if err != nil {
		return RemoteResult{}, err
	}
	var notices []string
	if archiveMeta.Truncated && archiveMeta.TruncateReason != "" {
		notices = append(notices, "Remote tarball scan truncated: "+archiveMeta.TruncateReason)
	}
	return RemoteResult{
		Files:   files,
		Skipped: skipped,
		Ref:     finalRef,
		Mode:    fmt.Sprintf("remote Codeberg tarball (zero local write, ref: %s)", finalRef),
		Archive: archiveMeta,
		Notices: notices,
	}, nil
}

func fetchAndScanTarball(
	ctx context.Context,
	client *http.Client,
	endpoint string,
	headers map[string]string,
	repo RemoteRepo,
	requestedRef string,
	maxTarBytes int64,
	tokenEnv string,
) ([]model.FileEntry, int, ArchiveMeta, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, 0, ArchiveMeta{}, "", err
	}
	req.Header.Set("User-Agent", "gitwasp")
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, ArchiveMeta{}, "", fmt.Errorf("requesting %s tarball: %w", repo.Host, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, 0, ArchiveMeta{}, "", formatRemoteHTTPError(resp, repo, requestedRef, tokenEnv)
	}

	if resp.ContentLength > maxTarBytes {
		return nil, 0, ArchiveMeta{}, "", errTarballTooLarge
	}

	tracker := &limitTracker{r: resp.Body, remaining: maxTarBytes}
	files, skipped, meta, err := CollectTarReader(tracker, true, repo.CloneURL, true)
	if tracker.exceeded {
		return nil, 0, ArchiveMeta{}, "", errTarballTooLarge
	}
	if err != nil {
		return nil, skipped, meta, "", err
	}

	sort.Slice(files, func(i, j int) bool {
		return files[i].Path < files[j].Path
	})

	resolvedRef := requestedRef
	if resolvedRef == "" {
		resolvedRef = extractRefFromArchive(resp.Header.Get("Content-Disposition"), meta.RootDir)
	}
	if resolvedRef == "" {
		resolvedRef = "default"
	}

	return files, skipped, meta, resolvedRef, nil
}

func fetchRemoteJSON(ctx context.Context, client *http.Client, endpoint string, headers map[string]string, repo RemoteRepo, ref, tokenEnv string, dest any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "gitwasp")
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("requesting %s API: %w", repo.Host, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusOK {
		if err := json.NewDecoder(resp.Body).Decode(dest); err != nil {
			return fmt.Errorf("decoding %s API response: %w", repo.Host, err)
		}
		return nil
	}
	return formatRemoteHTTPError(resp, repo, ref, tokenEnv)
}

func formatRemoteHTTPError(resp *http.Response, repo RemoteRepo, ref, tokenEnv string) error {
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, maxGitHubErrorBodySize))
	bodyLower := strings.ToLower(string(bodyBytes))
	fullName := repo.Namespace + "/" + repo.Repo

	switch resp.StatusCode {
	case http.StatusUnauthorized:
		return fmt.Errorf("%s authentication failed (401): check %s or --token", repo.Host, tokenEnv)
	case http.StatusForbidden, http.StatusTooManyRequests:
		if resp.Header.Get("X-RateLimit-Remaining") == "0" || strings.Contains(bodyLower, "rate limit") {
			return fmt.Errorf("%s API rate limit exceeded: set %s or pass --token to increase limit", repo.Host, tokenEnv)
		}
		return fmt.Errorf("%s access denied (%d) for %s", repo.Host, resp.StatusCode, fullName)
	case http.StatusNotFound:
		if ref != "" {
			return fmt.Errorf("repository %s (ref %q) not found or private on %s: set %s or pass --token for private repos", fullName, ref, repo.Host, tokenEnv)
		}
		return fmt.Errorf("repository %s not found or private on %s: set %s or pass --token for private repos", fullName, repo.Host, tokenEnv)
	default:
		return fmt.Errorf("%s API error (%d) for %s", repo.Host, resp.StatusCode, fullName)
	}
}

func resolveRemoteToken(provider, explicit string) string {
	if tok := strings.TrimSpace(explicit); tok != "" {
		return tok
	}
	switch provider {
	case ProviderGitHub:
		if tok := strings.TrimSpace(os.Getenv("GITHUB_TOKEN")); tok != "" {
			return tok
		}
		return strings.TrimSpace(os.Getenv("GH_TOKEN"))
	case ProviderGitLab:
		if tok := strings.TrimSpace(os.Getenv("GITLAB_TOKEN")); tok != "" {
			return tok
		}
		return strings.TrimSpace(os.Getenv("GL_TOKEN"))
	case ProviderCodeberg:
		if tok := strings.TrimSpace(os.Getenv("CODEBERG_TOKEN")); tok != "" {
			return tok
		}
		return strings.TrimSpace(os.Getenv("GITEA_TOKEN"))
	default:
		return ""
	}
}

func safeRedirectClient(base *http.Client) *http.Client {
	var c http.Client
	if base != nil {
		c = *base
	} else {
		c = http.Client{Timeout: defaultHTTPTimeout}
	}
	prevCheck := c.CheckRedirect
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		prev := via[len(via)-1]
		scheme := strings.ToLower(req.URL.Scheme)
		if scheme != "https" && scheme != "http" {
			return fmt.Errorf("disallowed redirect scheme %q", req.URL.Scheme)
		}
		if strings.EqualFold(prev.URL.Scheme, "https") && scheme == "http" {
			return errors.New("refusing HTTPS-to-HTTP redirect downgrade")
		}
		// Never forward credentials across hosts (e.g., api.github.com -> codeload.github.com).
		if !strings.EqualFold(req.URL.Host, prev.URL.Host) {
			req.Header.Del("Authorization")
			req.Header.Del("PRIVATE-TOKEN")
		}
		if prevCheck != nil {
			return prevCheck(req, via)
		}
		return nil
	}
	return &c
}

func escapeRefPath(ref string) string {
	parts := strings.Split(ref, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
}

func extractRefFromArchive(contentDisp, rootDir string) string {
	candidate := strings.TrimSpace(rootDir)
	if contentDisp != "" {
		if _, params, err := mime.ParseMediaType(contentDisp); err == nil {
			if fn := strings.TrimSpace(params["filename"]); fn != "" {
				fn = strings.TrimSuffix(fn, ".tar.gz")
				fn = strings.TrimSuffix(fn, ".tgz")
				fn = strings.TrimSuffix(fn, ".tar")
				if fn != "" {
					candidate = fn
				}
			}
		}
	}
	if idx := strings.LastIndexByte(candidate, '-'); idx >= 0 && idx+1 < len(candidate) {
		tail := candidate[idx+1:]
		if len(tail) >= 7 && len(tail) <= 40 && isHexString(tail) {
			return tail
		}
	}
	return ""
}

func isHexString(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}
