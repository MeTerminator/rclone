// Package pan123 provides an interface to the 123Pan cloud storage system.
package pan123

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rclone/rclone/backend/overview"
	"github.com/rclone/rclone/fs"
	"github.com/rclone/rclone/fs/config"
	"github.com/rclone/rclone/fs/config/configmap"
	"github.com/rclone/rclone/fs/config/configstruct"
	"github.com/rclone/rclone/fs/config/obscure"
	"github.com/rclone/rclone/fs/fserrors"
	"github.com/rclone/rclone/fs/fshttp"
	"github.com/rclone/rclone/fs/hash"
	"github.com/rclone/rclone/lib/dircache"
	"github.com/rclone/rclone/lib/encoder"
	"github.com/rclone/rclone/lib/pacer"
	"github.com/rclone/rclone/lib/rest"
)

const (
	primaryBaseURL    = "https://www.123pan.cn"
	fallbackBaseURL   = "https://api.123278.com"
	personalSpaceType = 1
	minSleep          = 20 * time.Millisecond
	maxSleep          = 10 * time.Second
	decayConstant     = 2
	defaultChunk      = 100
)

var clientHeaders = map[string]string{
	"platform":      "android",
	"devicename":    "Xiaomi",
	"app-version":   "61",
	"x-app-version": "2.4.0",
}

func init() {
	fs.Register(&fs.RegInfo{
		Name:        "123pan",
		Description: "123Pan Cloud Drive",
		NewFs:       NewFs,
		Overview:    &overview.BackendConfig{},
		Options: []fs.Option{{
			Name:     "user",
			Help:     "123Pan account (phone number or email).",
			Required: true,
		}, {
			Name:       "pass",
			Help:       "123Pan password.",
			IsPassword: true,
			Required:   true,
		}, {
			Name:      "token",
			Help:      "Cached Bearer JWT token (managed automatically).",
			Sensitive: true,
			Advanced:  true,
		}, {
			Name:     "root_folder_id",
			Help:     "ID of the root folder (leave blank for root).",
			Default:  "0",
			Advanced: true,
		}, {
			Name:     "list_chunk",
			Help:     "Number of items to list per page (max 100).",
			Default:  defaultChunk,
			Advanced: true,
		}, {
			Name:     config.ConfigEncoding,
			Help:     config.ConfigEncodingHelp,
			Advanced: true,
			Default: (encoder.Display |
				encoder.EncodeBackSlash |
				encoder.EncodeInvalidUtf8),
		}},
	})
}

// Options defines the configuration for this backend.
type Options struct {
	User         string               `config:"user"`
	Pass         string               `config:"pass"`
	Token        string               `config:"token"`
	RootFolderID string               `config:"root_folder_id"`
	ListChunk    int                  `config:"list_chunk"`
	Enc          encoder.MultiEncoder `config:"encoding"`
}

// Fs represents a remote 123pan drive.
type Fs struct {
	name     string
	root     string
	opt      Options
	m        configmap.Mapper
	features *fs.Features
	srv      *rest.Client
	dlClient *rest.Client
	dirCache *dircache.DirCache
	pacer    *fs.Pacer

	mu          sync.Mutex
	token       string
	useFallback bool
}

// Object describes a 123pan file object.
type Object struct {
	fs        *Fs
	remote    string
	id        int64
	size      int64
	modTime   time.Time
	md5       string
	s3keyFlag string
	fileName  string
}

type apiResp struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data"`
}

type loginData struct {
	Token string `json:"token"`
}

type fileItem struct {
	FileID       int64  `json:"FileId"`
	FileName     string `json:"FileName"`
	Type         int    `json:"Type"` // 0 = file, 1 = dir
	Size         int64  `json:"Size"`
	UpdateAt     string `json:"UpdateAt"`
	Etag         string `json:"Etag"`
	S3KeyFlag    string `json:"S3KeyFlag"`
	ParentFileID int64  `json:"ParentFileId"`
	Trashed      bool   `json:"Trashed"`
}

type fileListData struct {
	Total    int64      `json:"Total"`
	Next     string     `json:"Next"`
	InfoList []fileItem `json:"InfoList"`
}

type downloadInfoData struct {
	DownloadURL string `json:"DownloadUrl"`
	RedirectURL string `json:"RedirectUrl"`
}

func (f *Fs) baseURL() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.useFallback {
		return fallbackBaseURL
	}
	return primaryBaseURL
}

func (f *Fs) setFallback() {
	f.mu.Lock()
	f.useFallback = true
	f.mu.Unlock()
}

func (f *Fs) getToken() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.token
}

func (f *Fs) login(ctx context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	plainPass, err := obscure.Reveal(f.opt.Pass)
	if err != nil {
		// Allow plain password if not obscured
		plainPass = f.opt.Pass
	}

	reqBody := map[string]any{
		"type":     1,
		"passport": f.opt.User,
		"password": plainPass,
	}

	var out apiResp
	opts := rest.Opts{
		Method:       "POST",
		RootURL:      primaryBaseURL,
		Path:         "/b/api/user/sign_in",
		ExtraHeaders: clientHeaders,
	}
	if f.useFallback {
		opts.RootURL = fallbackBaseURL
	}

	err = f.pacer.Call(func() (bool, error) {
		resp, callErr := f.srv.CallJSON(ctx, &opts, reqBody, &out)
		if callErr != nil && opts.RootURL == primaryBaseURL {
			opts.RootURL = fallbackBaseURL
			f.useFallback = true
			resp, callErr = f.srv.CallJSON(ctx, &opts, reqBody, &out)
		}
		return shouldRetry(ctx, resp, callErr)
	})
	if err != nil {
		return "", fmt.Errorf("123pan login request failed: %w", err)
	}
	if out.Code != 200 {
		return "", fmt.Errorf("123pan login failed (code=%d): %s", out.Code, out.Message)
	}

	var ld loginData
	if err := json.Unmarshal(out.Data, &ld); err != nil || ld.Token == "" {
		return "", fmt.Errorf("123pan login invalid token response: %w", err)
	}

	f.token = ld.Token
	if f.m != nil {
		f.m.Set("token", ld.Token)
	}
	return ld.Token, nil
}

func (f *Fs) ensureToken(ctx context.Context) (string, error) {
	if tok := f.getToken(); tok != "" {
		return tok, nil
	}
	return f.login(ctx)
}

func (f *Fs) callAPI(ctx context.Context, method, apiPath string, params url.Values, reqBody, outData any) error {
	for attempt := range 2 {
		tok, err := f.ensureToken(ctx)
		if err != nil {
			return err
		}

		headers := make(map[string]string, len(clientHeaders)+1)
		for k, v := range clientHeaders {
			headers[k] = v
		}
		headers["authorization"] = "Bearer " + tok

		var out apiResp
		opts := rest.Opts{
			Method:       method,
			RootURL:      f.baseURL(),
			Path:         apiPath,
			Parameters:   params,
			ExtraHeaders: headers,
		}

		var httpResp *http.Response
		err = f.pacer.Call(func() (bool, error) {
			out = apiResp{}
			var callErr error
			if reqBody != nil {
				httpResp, callErr = f.srv.CallJSON(ctx, &opts, reqBody, &out)
			} else {
				httpResp, callErr = f.srv.CallJSON(ctx, &opts, nil, &out)
			}
			if callErr != nil && opts.RootURL == primaryBaseURL {
				f.setFallback()
				opts.RootURL = fallbackBaseURL
				if reqBody != nil {
					httpResp, callErr = f.srv.CallJSON(ctx, &opts, reqBody, &out)
				} else {
					httpResp, callErr = f.srv.CallJSON(ctx, &opts, nil, &out)
				}
			}
			if httpResp != nil && httpResp.StatusCode == http.StatusTooManyRequests {
				return true, callErr
			}
			if callErr == nil && out.Code == 100011 {
				return true, fmt.Errorf("123pan rate limited %s (code=%d): %s", apiPath, out.Code, out.Message)
			}
			return shouldRetry(ctx, httpResp, callErr)
		})
		if err != nil {
			if httpResp != nil && httpResp.StatusCode == http.StatusUnauthorized && attempt == 0 {
				if _, lerr := f.login(ctx); lerr != nil {
					return lerr
				}
				continue
			}
			return err
		}
		// code == 2 means token expired
		if out.Code == 2 && attempt == 0 {
			if _, lerr := f.login(ctx); lerr != nil {
				return lerr
			}
			continue
		}
		if out.Code != 0 {
			return fmt.Errorf("123pan API error %s (code=%d): %s", apiPath, out.Code, out.Message)
		}
		if outData != nil && len(out.Data) > 0 {
			if err := json.Unmarshal(out.Data, outData); err != nil {
				return fmt.Errorf("123pan decode %s response: %w", apiPath, err)
			}
		}
		return nil
	}
	return errors.New("123pan API authentication failed after retry")
}

func shouldRetry(ctx context.Context, resp *http.Response, err error) (bool, error) {
	if fserrors.ContextError(ctx, &err) {
		return false, err
	}
	if resp != nil && (resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500) {
		return true, err
	}
	return fserrors.ShouldRetry(err), err
}

// NewFs constructs an Fs from the path, container:path.
func NewFs(ctx context.Context, name, root string, m configmap.Mapper) (fs.Fs, error) {
	opt := new(Options)
	err := configstruct.Set(m, opt)
	if err != nil {
		return nil, err
	}
	if opt.ListChunk <= 0 || opt.ListChunk > 100 {
		opt.ListChunk = defaultChunk
	}
	if opt.RootFolderID == "" {
		opt.RootFolderID = "0"
	}

	root = strings.Trim(root, "/")
	httpClient := fshttp.NewClient(ctx)

	f := &Fs{
		name:     name,
		root:     root,
		opt:      *opt,
		m:        m,
		srv:      rest.NewClient(httpClient),
		dlClient: rest.NewClient(fshttp.NewClient(ctx)),
		pacer:    fs.NewPacer(ctx, pacer.NewDefault(pacer.MinSleep(minSleep), pacer.MaxSleep(maxSleep), pacer.DecayConstant(decayConstant))),
		token:    opt.Token,
	}
	f.features = (&fs.Features{
		CanHaveEmptyDirectories: true,
		ReadMimeType:            false,
	}).Fill(ctx, f)

	f.dirCache = dircache.New(root, opt.RootFolderID, f)

	err = f.dirCache.FindRoot(ctx, false)
	if err != nil {
		// Assume it is a file if FindRoot fails
		newRoot, remote := dircache.SplitPath(root)
		tempF := *f
		tempF.dirCache = dircache.New(newRoot, opt.RootFolderID, &tempF)
		tempF.root = newRoot
		err = tempF.dirCache.FindRoot(ctx, false)
		if err != nil {
			return f, nil
		}
		_, err = tempF.NewObject(ctx, remote)
		if err != nil {
			return f, nil
		}
		f.features.Fill(ctx, &tempF)
		f.dirCache = tempF.dirCache
		f.root = tempF.root
		return f, fs.ErrorIsFile
	}
	return f, nil
}

// Name of the remote (as passed into NewFs).
func (f *Fs) Name() string { return f.name }

// Root of the remote (as passed into NewFs).
func (f *Fs) Root() string { return f.root }

// String converts this Fs to a string.
func (f *Fs) String() string { return fmt.Sprintf("123pan root '%s'", f.root) }

// Features returns the optional features of this Fs.
func (f *Fs) Features() *fs.Features { return f.features }

// Precision of the ModTimes in this Fs.
func (f *Fs) Precision() time.Duration { return time.Second }

// Hashes returns the supported hash sets.
func (f *Fs) Hashes() hash.Set { return hash.NewHashSet(hash.MD5) }

// DirCacheFlush resets the directory cache.
func (f *Fs) DirCacheFlush() { f.dirCache.ResetRoot() }

// FindLeaf finds a directory of name leaf in the folder with ID pathID.
func (f *Fs) FindLeaf(ctx context.Context, pathID, leaf string) (pathIDOut string, found bool, err error) {
	items, err := f.listItems(ctx, pathID)
	if err != nil {
		return "", false, err
	}
	leafDec := f.opt.Enc.FromStandardName(leaf)
	for _, it := range items {
		if it.Type == 1 && (it.FileName == leafDec || it.FileName == leaf) {
			return strconv.FormatInt(it.FileID, 10), true, nil
		}
	}
	return "", false, nil
}

// CreateDir makes a directory with pathID as parent and name leaf.
func (f *Fs) CreateDir(ctx context.Context, pathID, leaf string) (newID string, err error) {
	return "", fs.ErrorNotImplemented
}

func (f *Fs) listItems(ctx context.Context, dirID string) ([]fileItem, error) {
	var all []fileItem
	page := 1
	for {
		params := url.Values{
			"driveId":              {"0"},
			"spaceType":            {strconv.Itoa(personalSpaceType)},
			"limit":                {strconv.Itoa(f.opt.ListChunk)},
			"next":                 {"0"},
			"orderBy":              {"file_id"},
			"orderDirection":       {"asc"},
			"parentFileId":         {dirID},
			"trashed":              {"false"},
			"SearchData":           {""},
			"Page":                 {strconv.Itoa(page)},
			"OnlyLookAbnormalFile": {"0"},
		}
		var data fileListData
		if err := f.callAPI(ctx, "GET", "/api/file/list/new", params, nil, &data); err != nil {
			return nil, err
		}
		if len(data.InfoList) == 0 {
			break
		}
		for _, it := range data.InfoList {
			if !it.Trashed {
				all = append(all, it)
			}
		}
		if int64(len(all)) >= data.Total || len(data.InfoList) < f.opt.ListChunk {
			break
		}
		page++
	}
	return all, nil
}

func parseTime(s string) time.Time {
	s = strings.TrimSpace(s)
	if s == "" || s == "0" {
		return time.Unix(0, 0)
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t
	}
	if t, err := time.Parse("2006-01-02 15:04:05", s); err == nil {
		return t
	}
	if sec, err := strconv.ParseInt(s, 10, 64); err == nil {
		return time.Unix(sec, 0)
	}
	return time.Unix(0, 0)
}

// List the objects and directories in dir into entries.
func (f *Fs) List(ctx context.Context, dir string) (entries fs.DirEntries, err error) {
	dirID, err := f.dirCache.FindDir(ctx, dir, false)
	if err != nil {
		return nil, err
	}
	items, err := f.listItems(ctx, dirID)
	if err != nil {
		return nil, err
	}
	for _, it := range items {
		remote := path.Join(dir, f.opt.Enc.ToStandardName(it.FileName))
		modTime := parseTime(it.UpdateAt)
		if it.Type == 1 {
			idStr := strconv.FormatInt(it.FileID, 10)
			f.dirCache.Put(remote, idStr)
			d := fs.NewDir(remote, modTime).SetID(idStr).SetSize(it.Size)
			entries = append(entries, d)
		} else {
			o := &Object{
				fs:        f,
				remote:    remote,
				id:        it.FileID,
				size:      it.Size,
				modTime:   modTime,
				md5:       strings.ToLower(strings.TrimSpace(it.Etag)),
				s3keyFlag: it.S3KeyFlag,
				fileName:  it.FileName,
			}
			entries = append(entries, o)
		}
	}
	return entries, nil
}

// NewObject finds the Object at remote.
func (f *Fs) NewObject(ctx context.Context, remote string) (fs.Object, error) {
	leaf, dirID, err := f.dirCache.FindPath(ctx, remote, false)
	if err != nil {
		if errors.Is(err, fs.ErrorDirNotFound) {
			return nil, fs.ErrorObjectNotFound
		}
		return nil, err
	}
	items, err := f.listItems(ctx, dirID)
	if err != nil {
		return nil, err
	}
	leafDec := f.opt.Enc.FromStandardName(leaf)
	for _, it := range items {
		if it.Type == 0 && (it.FileName == leafDec || it.FileName == leaf) {
			return &Object{
				fs:        f,
				remote:    remote,
				id:        it.FileID,
				size:      it.Size,
				modTime:   parseTime(it.UpdateAt),
				md5:       strings.ToLower(strings.TrimSpace(it.Etag)),
				s3keyFlag: it.S3KeyFlag,
				fileName:  it.FileName,
			}, nil
		}
	}
	return nil, fs.ErrorObjectNotFound
}

// Put is not implemented (read-only 123pan source).
func (f *Fs) Put(ctx context.Context, in io.Reader, src fs.ObjectInfo, options ...fs.OpenOption) (fs.Object, error) {
	return nil, fs.ErrorNotImplemented
}

// Mkdir is not implemented.
func (f *Fs) Mkdir(ctx context.Context, dir string) error {
	return fs.ErrorNotImplemented
}

// Rmdir is not implemented.
func (f *Fs) Rmdir(ctx context.Context, dir string) error {
	return fs.ErrorNotImplemented
}

// Object methods

func (o *Object) Fs() fs.Info                         { return o.fs }
func (o *Object) Remote() string                      { return o.remote }
func (o *Object) String() string                      { return o.remote }
func (o *Object) ModTime(ctx context.Context) time.Time { return o.modTime }
func (o *Object) Size() int64                         { return o.size }
func (o *Object) Storable() bool                      { return true }
func (o *Object) ID() string                          { return strconv.FormatInt(o.id, 10) }

func (o *Object) Hash(ctx context.Context, t hash.Type) (string, error) {
	if t == hash.MD5 {
		if len(o.md5) == 32 {
			return o.md5, nil
		}
		return "", nil
	}
	return "", hash.ErrUnsupported
}

func (o *Object) SetModTime(ctx context.Context, t time.Time) error {
	return fs.ErrorNotImplemented
}

func (o *Object) Update(ctx context.Context, in io.Reader, src fs.ObjectInfo, options ...fs.OpenOption) error {
	return fs.ErrorNotImplemented
}

func (o *Object) Remove(ctx context.Context) error {
	return fs.ErrorNotImplemented
}

func (o *Object) getDownloadURL(ctx context.Context) (string, error) {
	reqBody := map[string]any{
		"driveId":   0,
		"etag":      o.md5,
		"fileId":    o.id,
		"s3keyFlag": o.s3keyFlag,
		"type":      0,
		"fileName":  o.fileName,
		"size":      o.size,
	}
	var data downloadInfoData
	if err := o.fs.callAPI(ctx, "POST", "/a/api/file/download_info", nil, reqBody, &data); err != nil {
		return "", err
	}
	if data.RedirectURL != "" {
		return data.RedirectURL, nil
	}
	if data.DownloadURL != "" {
		return data.DownloadURL, nil
	}
	return "", fmt.Errorf("123pan download_info returned empty URL for %s", o.remote)
}

// Open opens the file for read.
func (o *Object) Open(ctx context.Context, options ...fs.OpenOption) (io.ReadCloser, error) {
	dlURL, err := o.getDownloadURL(ctx)
	if err != nil {
		return nil, err
	}

	fs.FixRangeOption(options, o.size)
	opts := rest.Opts{
		Method:  "GET",
		RootURL: dlURL,
		Options: options,
	}
	var resp *http.Response
	err = o.fs.pacer.Call(func() (bool, error) {
		var callErr error
		resp, callErr = o.fs.dlClient.Call(ctx, &opts)
		return shouldRetry(ctx, resp, callErr)
	})
	if err != nil {
		return nil, err
	}
	return resp.Body, nil
}

// Check interfaces
var (
	_ fs.Fs              = (*Fs)(nil)
	_ fs.DirCacheFlusher = (*Fs)(nil)
	_ fs.Object          = (*Object)(nil)
	_ fs.IDer            = (*Object)(nil)
)
