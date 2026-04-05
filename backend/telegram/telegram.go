// Package telegram provides an interface to Telegram cloud storage
// using the MTProto API via the gotd/td library.
//
// The "Saved Messages" conversation is used as the sole storage backend.
// Messages containing documents are used as file objects. File metadata
// (path, modtime, hash) is stored as JSON in the message text.
package telegram

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/cenkalti/backoff/v4"
	"github.com/gotd/td/bin"
	"github.com/gotd/td/crypto"
	"github.com/gotd/td/session"
	"github.com/gotd/td/telegram"
	"github.com/gotd/td/telegram/auth"
	"github.com/gotd/td/telegram/downloader"
	"github.com/gotd/td/telegram/uploader"
	"github.com/gotd/td/tg"
	"github.com/gotd/td/tgerr"
	"go.uber.org/zap"

	"github.com/rclone/rclone/backend/telegram/api"
	"github.com/rclone/rclone/fs"
	"github.com/rclone/rclone/fs/config"
	"github.com/rclone/rclone/fs/config/configmap"
	"github.com/rclone/rclone/fs/config/configstruct"
	"github.com/rclone/rclone/fs/config/obscure"
	"github.com/rclone/rclone/fs/hash"
	"github.com/rclone/rclone/lib/encoder"
	"github.com/rclone/rclone/lib/pacer"
)

// errFound is a sentinel error used to short-circuit list() iteration
// when the target object has been found (e.g. in NewObject).
var errFound = errors.New("object found")

const (
	minSleep      = 100 * time.Millisecond
	maxSleep      = 30 * time.Second
	decayConstant = 1                  // bigger = slower decay, exponential
	maxFileSize   = 2000 * 1024 * 1024 // 2 GB Telegram limit

	// maxPartSizeDownload is the maximum chunk size for download.getFile requests.
	// Per Telegram API docs this must be 1 MB (and must be a multiple of 4 KB).
	maxPartSizeDownload = 1024 * 1024

	// defaultPoolSize is the number of connections per DC in the pool.
	defaultPoolSize = 2

	// reconnectTimeout controls the maximum elapsed time for exponential reconnect backoff.
	reconnectTimeout = 5 * time.Minute
)

// threadsLevels maps file size to optimal thread count, inspired by TDL.
// Small files incur too much coordination overhead with many threads.
var threadsLevels = []struct {
	threads int
	size    int64
}{
	{1, 1 << 20},  // < 1 MB:  1 thread
	{2, 5 << 20},  // < 5 MB:  2 threads
	{4, 20 << 20}, // < 20 MB: 4 threads
	{8, 50 << 20}, // < 50 MB: 8 threads
}

// bestThreads returns the optimal number of download/upload threads for the
// given file size, capped to max threads (from Options.Threads).
func bestThreads(size, max int) int {
	if max <= 0 {
		max = 4
	}
	for _, level := range threadsLevels {
		if size < int(level.size) {
			if level.threads < max {
				return level.threads
			}
			return max
		}
	}
	return max
}

// takeoutInvoker wraps a tg.Invoker so that all RPC calls are routed through
// an active takeout session (InvokeWithTakeoutRequest) for higher rate limits.
// This mirrors the technique used in TDL (core/middlewares/takeout/middleware.go).
type takeoutInvoker struct {
	inner     tg.Invoker
	takeoutID int64
}

// takeoutEncoderObject wraps a bin.Encoder so it also satisfies bin.Object
// (which requires both Encode and Decode). The Decode is a no-op because
// InvokeWithTakeoutRequest wraps an encoder; the actual response is decoded
// by the next invoker in the chain.
type takeoutEncoderObject struct{ bin.Encoder }

func (takeoutEncoderObject) Decode(_ *bin.Buffer) error { return nil }

func (t takeoutInvoker) Invoke(ctx context.Context, input bin.Encoder, output bin.Decoder) error {
	return t.inner.Invoke(ctx, &tg.InvokeWithTakeoutRequest{
		TakeoutID: t.takeoutID,
		Query:     takeoutEncoderObject{input},
	}, output)
}

// internalTGErrors are Telegram server-side errors that should be retried
// (from TDL's retry middleware).
var internalTGErrors = []string{
	"Timedout",
	"No workers running",
	"RPC_CALL_FAIL",
	"RPC_MCGET_FAIL",
	"WORKER_BUSY_TOO_LONG_RETRY",
	"memory limit exit",
}

// Register with Fs
func init() {
	fs.Register(&fs.RegInfo{
		Name:        "telegram",
		Description: "Telegram",
		NewFs:       NewFs,
		Config:      Config,
		Options: []fs.Option{
			{
				Name:     "api_id",
				Help:     "Telegram API ID.\n\nGet this from https://my.telegram.org/apps",
				Required: true,
			},
			{
				Name:      "api_hash",
				Help:      "Telegram API Hash.\n\nGet this from https://my.telegram.org/apps",
				Required:  true,
				Sensitive: true,
			},
			{
				Name:     "phone",
				Help:     "Phone number for Telegram authentication.\n\nMust include country code, e.g. +1234567890",
				Required: true,
			},
			{
				Name:      "password",
				Help:      "Two-factor authentication password, if enabled on your Telegram account.",
				Sensitive: true,
				Advanced:  true,
				Hide:      fs.OptionHideBoth,
			},
			{
				Name:      "session",
				Help:      "Telegram session persistence.",
				Hide:      fs.OptionHideBoth,
				Sensitive: true,
			},
			{
				Name:     "chunk_size",
				Help:     "Upload chunk size.\n\nLarger chunks are faster but use more memory.",
				Default:  fs.SizeSuffix(512 * 1024), // 512 KiB
				Advanced: true,
			},
			{
				Name:     "chat_id",
				Help:     "Telegram Chat ID or Username.\n\nLeave blank to use 'Saved Messages'. Can be a numeric ID or a @username.",
				Advanced: true,
			},
			{
				Name:     "no_metadata",
				Help:     "Disable rclone metadata in message captions.\n\nFiles will be listed by their Telegram filename. Directories are not supported in this mode.",
				Default:  false,
				Advanced: true,
			},
			{
				Name:     "threads",
				Help:     "Maximum number of parallel upload/download threads per file.\n\nHigher values improve throughput for large files but use more memory.\nSet to 0 to use auto-selection based on file size.",
				Default:  4,
				Advanced: true,
			},
			{
				Name:     "pool_size",
				Help:     "Number of connections to maintain per Telegram datacenter.\n\nIncreasing this can improve throughput when transferring many files concurrently.",
				Default:  defaultPoolSize,
				Advanced: true,
			},
			{
				Name:     "takeout",
				Help:     "Enable Telegram takeout mode for downloads.\n\nWhen enabled, downloads are wrapped in a takeout session which grants higher rate limits for file access. Useful when downloading many files or from accounts with Premium.\n\nNote: Takeout sessions are only available for the account owner.",
				Default:  false,
				Advanced: true,
			},
			{
				Name:     config.ConfigEncoding,
				Help:     config.ConfigEncodingHelp,
				Advanced: true,
				Default: (encoder.Display |
					encoder.EncodeBackSlash |
					encoder.EncodeInvalidUtf8),
			},
		},
	})
}

// Options defines the configuration for this backend
type Options struct {
	AppID      int                  `config:"api_id"`
	AppHash    string               `config:"api_hash"`
	Phone      string               `config:"phone"`
	Password   string               `config:"password"`
	Session    string               `config:"session"`
	ChunkSize  fs.SizeSuffix        `config:"chunk_size"`
	Enc        encoder.MultiEncoder `config:"encoding"`
	ChatID     string               `config:"chat_id"`
	NoMetadata bool                 `config:"no_metadata"`
	Threads    int                  `config:"threads"`
	PoolSize   int                  `config:"pool_size"`
	Takeout    bool                 `config:"takeout"`
}

// dcPool manages per-DC connection pools for optimized file transfers.
// Each entry holds a CloseInvoker that multiplexes connections to one DC.
type dcPool struct {
	mu       sync.Mutex
	client   *telegram.Client
	invokers map[int]telegram.CloseInvoker
	size     int64
}

func newDCPool(client *telegram.Client, size int64) *dcPool {
	return &dcPool{
		client:   client,
		invokers: make(map[int]telegram.CloseInvoker),
		size:     size,
	}
}

// clientFor returns a *tg.Client connected to the given DC.
// For the current DC it creates a Pool; for remote DCs it uses DC().
func (p *dcPool) clientFor(ctx context.Context, dcID int) *tg.Client {
	p.mu.Lock()
	defer p.mu.Unlock()

	if inv, ok := p.invokers[dcID]; ok {
		return tg.NewClient(inv)
	}

	// Lazy-init the pool/DC connection
	currentDC := p.client.Config().ThisDC
	var inv telegram.CloseInvoker
	var err error
	if dcID == currentDC {
		inv, err = p.client.Pool(p.size)
	} else {
		inv, err = p.client.DC(ctx, dcID, p.size)
	}
	if err != nil {
		// Degrade gracefully: fall back to the default client
		return p.client.API()
	}
	p.invokers[dcID] = inv
	return tg.NewClient(inv)
}

func (p *dcPool) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, inv := range p.invokers {
		_ = inv.Close()
	}
}

// messageEntry holds cached metadata for a single message/file.
type messageEntry struct {
	meta  *api.FileMetadata
	msgID int
}

// Fs represents a remote telegram server (using Saved Messages)
type Fs struct {
	name      string            // name of this remote
	root      string            // the path we are working on if any
	opt       Options           // parsed options
	features  *fs.Features      // optional features
	client    *telegram.Client  // gotd/td client
	tgClient  *tg.Client        // Telegram RPC caller (default DC)
	pool      *dcPool           // per-DC connection pool for parallel transfers
	pacer     *fs.Pacer         // pacer for rate limiting
	peer      tg.InputPeerClass // Resolved peer for storage
	takeoutID int64             // >0 if a takeout session is active

	cacheMu    sync.RWMutex             // protects messageCache and cacheBuilt
	msgCache   map[string]*messageEntry // path → message entry cache
	cacheBuilt bool                     // true after the first full list() populates the cache
}

// Object describes a telegram file
type Object struct {
	fs        *Fs       // what this object is part of
	remote    string    // The remote path
	size      int64     // size of the object
	modTime   time.Time // modification time of the object
	mimeType  string    // MIME type of the object
	sha256sum string    // SHA-256 hash if available
	msgID     int       // Telegram message ID containing this file
}

// telegramReader is an io.ReadCloser returned by Object.Open() that also
// implements fs.RangeSeeker. Implementing RangeSeeker allows the VFS
// chunkedreader (fs/chunkedreader/sequential.go) to reposition the stream
// in-place without calling Object.Open() again — avoiding the extra
// MessagesGetMessages round-trip on every seek. This makes random-access
// workloads like video timeline scrubbing efficient.
type telegramReader struct {
	ctx context.Context // base context (from Open caller)
	o   *Object
	doc *tg.Document // document ref fetched once in Open(), reused across seeks

	mu     sync.Mutex         // protects all mutable fields below
	cancel context.CancelFunc // cancels the current download goroutine; never nil after startDownload
	pr     *io.PipeReader     // read end of the active download pipe; nil when not yet started / after seek
	pw     *io.PipeWriter     // write end; kept to allow closing from RangeSeek/Close
	closed bool               // true after Close() is called

	offset int64 // logical byte offset the next download will start from
	limit  int64 // bytes remaining to deliver to the caller; -1 = until EOF
}

// ------------------------------------------------------------

// parsePath parses a telegram 'url'
func parsePath(path string) (root string) {
	root = strings.Trim(path, "/")
	return
}

// setRoot changes the root of the Fs
func (f *Fs) setRoot(root string) {
	f.root = parsePath(root)
}

// NewFs constructs an Fs from the path
func NewFs(ctx context.Context, name, root string, m configmap.Mapper) (fs.Fs, error) {
	// Parse config into Options struct
	opt := new(Options)
	err := configstruct.Set(m, opt)
	if err != nil {
		return nil, err
	}

	f := &Fs{
		name:  name,
		opt:   *opt,
		pacer: fs.NewPacer(ctx, pacer.NewDefault(pacer.MinSleep(minSleep), pacer.MaxSleep(maxSleep), pacer.DecayConstant(decayConstant))),
	}
	f.setRoot(root)

	f.features = (&fs.Features{
		ReadMimeType: true,
		SlowHash:     true,
		// Telegram's upload.getFile API operates in 1 MiB internal blocks;
		// requesting larger chunks from the VFS would cause excessive
		// pre-fetching via the async reader without any performance benefit.
		// Capping the VFS read chunk size at 1 MiB matches Telegram's natural
		// transfer unit and ensures the async reader fills quickly.
		MaxReadChunkSize: 1 * 1024 * 1024,
	}).Fill(ctx, f)

	// Set up session storage
	sessionStorage := &configSessionStorage{m: m}

	// Build default middlewares: retry → recovery (with exponential backoff).
	// These are applied to every RPC call on the client.
	defMiddlewares := newDefaultMiddlewares(ctx)

	// Create the Telegram client with proper production configuration
	// (reconnection backoff, retry intervals, dial timeout, middlewares).
	f.client = telegram.NewClient(opt.AppID, opt.AppHash, telegram.Options{
		SessionStorage: sessionStorage,
		ReconnectionBackoff: func() backoff.BackOff {
			b := backoff.NewExponentialBackOff()
			b.Multiplier = 1.1
			b.MaxElapsedTime = reconnectTimeout
			b.MaxInterval = 10 * time.Second
			return b
		},
		RetryInterval: 5 * time.Second,
		MaxRetries:    5,
		DialTimeout:   10 * time.Second,
		Middlewares:   defMiddlewares,
	})

	// Connect and authenticate
	err = f.connect(ctx)
	if err != nil {
		return nil, fmt.Errorf("telegram: failed to connect: %w", err)
	}

	// Resolve storage peer
	err = f.resolvePeer(ctx)
	if err != nil {
		return nil, fmt.Errorf("telegram: failed to resolve chat: %w", err)
	}

	// Check if this root directory exists, or file exists
	if f.root != "" {
		_, err := f.NewObject(ctx, "")
		if err == nil {
			// root is a file
			f.setRoot(path.Dir(f.root))
			if f.root == "." {
				f.setRoot("")
			}
			return f, fs.ErrorIsFile
		}
	}

	return f, nil
}

// connect establishes the client connection and verifies authentication.
// After a successful auth check it also initialises the DC pool.
func (f *Fs) connect(ctx context.Context) error {
	ch := make(chan error, 1)

	bgCtx, cancel := context.WithCancel(context.Background())
	f.features.Shutdown = func(shutCtx context.Context) error {
		// Finish any active takeout session cleanly before disconnecting.
		if f.takeoutID != 0 {
			finishReq := &tg.AccountFinishTakeoutSessionRequest{Success: true}
			finishReq.SetFlags()
			if _, err := f.tgClient.AccountFinishTakeoutSession(shutCtx, finishReq); err != nil {
				fs.Logf(f, "telegram: could not finish takeout session: %v", err)
			} else {
				fs.Debugf(f, "telegram: takeout session finished (id=%d)", f.takeoutID)
			}
			f.takeoutID = 0
		}
		// Shut down the DC pool before stopping the client.
		if f.pool != nil {
			f.pool.close()
		}
		cancel()
		return nil
	}

	go func() {
		err := f.client.Run(bgCtx, func(cCtx context.Context) error {
			f.tgClient = f.client.API()

			fs.Debugf(f, "API call: Auth.Status")
			status, err := f.client.Auth().Status(cCtx)
			if err != nil {
				ch <- fmt.Errorf("auth status: %w", err)
				return err
			}

			if !status.Authorized {
				ch <- errors.New("not authenticated. Please run `rclone config reconnect telegram:` to authenticate")
				return nil
			}

			// Initialise the DC pool now that we have an active client.
			poolSize := int64(f.opt.PoolSize)
			if poolSize <= 0 {
				poolSize = defaultPoolSize
			}
			f.pool = newDCPool(f.client, poolSize)

			// Optionally start a takeout session for higher download rate limits.
			if f.opt.Takeout {
				req := &tg.AccountInitTakeoutSessionRequest{
					Files:       true,
					FileMaxSize: 4000 * 1024 * 1024, // 4 GB
				}
				req.SetFlags()
				session, err := f.tgClient.AccountInitTakeoutSession(cCtx, req)
				if err != nil {
					fs.Logf(f, "telegram: could not start takeout session: %v (continuing without takeout)", err)
				} else {
					f.takeoutID = session.ID
					fs.Debugf(f, "telegram: takeout session started (id=%d)", f.takeoutID)
				}
			}

			ch <- nil

			<-cCtx.Done()
			return cCtx.Err()
		})
		if err != nil && err != context.Canceled {
			select {
			case ch <- err:
			default:
			}
		}
	}()

	select {
	case err := <-ch:
		if err != nil {
			cancel()
			return err
		}
	case <-ctx.Done():
		cancel()
		return ctx.Err()
	}

	return nil
}

// ------------------------------------------------------------
// Config and Session Management
// ------------------------------------------------------------

type configSessionStorage struct {
	m configmap.Mapper
}

func (c *configSessionStorage) LoadSession(ctx context.Context) ([]byte, error) {
	val, ok := c.m.Get("session")
	if !ok || val == "" {
		return nil, session.ErrNotFound
	}
	return []byte(val), nil
}

func (c *configSessionStorage) StoreSession(ctx context.Context, data []byte) error {
	c.m.Set("session", string(data))
	return nil
}

// Config callback for interactive Telegram authentication
func Config(ctx context.Context, name string, m configmap.Mapper, config fs.ConfigIn) (*fs.ConfigOut, error) {
	appIDStr, ok := m.Get("api_id")
	if !ok || appIDStr == "" {
		return nil, errors.New("api_id is required")
	}
	appHash, ok := m.Get("api_hash")
	if !ok || appHash == "" {
		return nil, errors.New("api_hash is required")
	}
	phone, ok := m.Get("phone")
	if !ok || phone == "" {
		return nil, errors.New("phone is required")
	}

	appID := 0
	fmt.Sscan(appIDStr, &appID)

	sessionStorage := &configSessionStorage{m: m}

	// Only create a verbose gotd logger when rclone is in debug mode (-vv).
	// Otherwise use a no-op logger to avoid flooding the output with
	// gotd's internal debug messages.
	var zapLogger *zap.Logger
	if fs.GetConfig(ctx).LogLevel >= fs.LogLevelDebug {
		zapLogger, _ = zap.NewDevelopment()
	} else {
		zapLogger = zap.NewNop()
	}

	client := telegram.NewClient(appID, appHash, telegram.Options{
		SessionStorage: sessionStorage,
		Logger:         zapLogger,
		Device: telegram.DeviceConfig{
			DeviceModel:    "rclone",
			SystemVersion:  "unknown",
			AppVersion:     "v0.1.0",
			SystemLangCode: "en",
			LangPack:       "",
			LangCode:       "en",
		},
	})

	switch config.State {
	case "":
		// Start auth explicitly
		return fs.ConfigGoto("send_code")

	case "send_code":
		errCh := make(chan error, 1)

		go func() {
			var flowErr error
			// If context is canceled due to PHONE_MIGRATE internal reconnects,
			// retry client.Run until it stabilizes and succeeds
			for retries := 0; retries < 5; retries++ {
				flowErr = client.Run(ctx, func(cCtx context.Context) error {
					fs.Debugf(nil, "API call: Auth.Status (config send_code)")
					status, err := client.Auth().Status(cCtx)
					if err != nil {
						return err
					}
					if status.Authorized {
						return nil // Already authorized
					}

					flow := auth.NewFlow(
						&configAuthenticator{
							phone: phone,
							m:     m,
						},
						auth.SendCodeOptions{},
					)

					return flow.Run(cCtx, client.Auth())
				})

				// If it wasn't a context cancellation, or if it succeeded, stop retrying.
				if flowErr == nil || !errors.Is(flowErr, context.Canceled) {
					break
				}
				time.Sleep(1 * time.Second)
			}
			// Signal completion to both the send_code handler (via errCh)
			// and the code/password handlers (via global channels).
			// The send_code handler may have already returned, so use
			// non-blocking sends on errCh.
			select {
			case errCh <- flowErr:
			default:
			}
			// After the send_code handler has returned, the code/password
			// handlers wait on the global channels. Signal them too.
			if flowErr != nil {
				select {
				case configErrCh <- flowErr:
				default:
				}
			} else {
				select {
				case configStateCh <- "done":
				default:
				}
			}
		}()

		// On send_code, we wait for the authenticator to ask for the code.
		// It will pause and we can return the config input prompt.
		select {
		case err := <-errCh:
			if err != nil {
				return nil, err
			}
			fs.Infof(nil, "Already authenticated successfully")
			return nil, nil // Done
		case <-configStateCh:
			// The authenticator is waiting for code input.
			return fs.ConfigInput("code", "config_code", "Enter Telegram verification code sent to your phone:")
		}

	case "code":
		code := config.Result
		if code == "" {
			return fs.ConfigError("code", "Code can't be blank. Type 'resend' to request an SMS.")
		}

		if code == "resend" {
			// User wants to trigger SMS code explicitly
			codeHash, _ := m.Get("code_hash")
			if codeHash == "" {
				return fs.ConfigError("send_code", "Lost authentication session. Try Again.")
			}

			errCh := make(chan error, 1)
			go func() {
				err := client.Run(ctx, func(cCtx context.Context) error {
					fs.Debugf(nil, "API call: Auth.ResendCode phone=%q", phone)
					_, err := client.Auth().ResendCode(cCtx, phone, codeHash)
					return err
				})
				errCh <- err
			}()

			err := <-errCh
			if err != nil {
				return fs.ConfigError("code", fmt.Sprintf("Failed to resend code: %v", err))
			}

			fs.Infof(nil, "Successfully requested SMS code.")
			return fs.ConfigInput("code", "config_code", "Enter Telegram verification code sent via SMS:")
		}

		// Send code to the waiting authenticator
		select {
		case configCodeCh <- code:
		case <-time.After(5 * time.Second):
			return fs.ConfigError("code", "Authentication flow timed out waiting for code. Type 'resend' to restart.")
		}

		// Wait to see if we need a password or if auth completes
		select {
		case err := <-configErrCh:
			// Flow finished with an error
			return fs.ConfigConfirm("send_code", true, "config_retry", fmt.Sprintf("Authentication failed: %v\n\nTry Again?", err))
		case state := <-configStateCh:
			if state == "password" {
				return fs.ConfigPassword("password", "config_password", "Two-factor authentication is enabled. Enter password:")
			}
			if state == "done" {
				fs.Infof(nil, "Authenticated successfully")
				return fs.ConfigGoto("chat_menu")
			}
			return nil, fmt.Errorf("unexpected state %q", state)
		}

	case "password":
		password := config.Result

		// fs.ConfigPassword returns an obscured (encrypted) password via
		// ChoosePassword → obscure.MustObscure. We must reveal it to get
		// the plain-text password that Telegram's 2FA check expects.
		if password != "" {
			revealed, err := obscure.Reveal(password)
			if err != nil {
				// If reveal fails, the value might already be plain text
				// (e.g. from a non-interactive frontend). Use as-is.
				fs.Debugf(nil, "telegram: password reveal failed (using as-is): %v", err)
			} else {
				password = revealed
			}
		}

		// 2FA password is mandatory — Telegram will reject an empty password
		// with PASSWORD_HASH_INVALID. Do not allow the user to skip it.
		if password == "" {
			return fs.ConfigPassword("password", "config_password", "Password cannot be empty. Your account requires 2FA. Enter password:")
		}

		// Send password to the waiting authenticator
		configPasswordCh <- password

		// Wait for flow to finish
		select {
		case err := <-configErrCh:
			// Flow finished with an error
			return fs.ConfigConfirm("send_code", true, "config_retry", fmt.Sprintf("Authentication failed: %v\n\nTry Again?", err))
		case state := <-configStateCh:
			if state == "done" {
				fs.Infof(nil, "Authenticated successfully with 2FA")
				return fs.ConfigGoto("chat_menu")
			}
			return nil, fmt.Errorf("unexpected state %q", state)
		}

	case "chat_menu":
		return fs.ConfigChooseExclusiveFixed("chat_mode", "config_chat_mode", "How would you like to select the Chat ID?", []fs.OptionExample{
			{Value: "", Help: "Use Saved Messages (your personal cloud storage)"},
			{Value: "manual", Help: "Enter Chat ID or username manually"},
			{Value: "search", Help: "Search for a group/channel by title"},
			{Value: "browse", Help: "Browse all active groups and channels"},
		})

	case "chat_manual":
		return fs.ConfigInput("chat_id", "config_chat_id", "Enter Telegram Chat ID or Username (e.g. -100... or @my_channel):")

	case "chat_search":
		return fs.ConfigInput("chat_search_results", "config_chat_search", "Enter search term (title or username):")

	case "chat_browse", "chat_search_results":
		searchQuery := ""
		if config.State == "chat_search_results" {
			searchQuery = config.Result
		}

		choices := []fs.OptionExample{}
		errCh := make(chan error, 1)

		go func() {
			err := client.Run(ctx, func(cCtx context.Context) error {
				api := client.API()
				res, err := api.MessagesGetDialogs(cCtx, &tg.MessagesGetDialogsRequest{
					Limit:      100,
					OffsetPeer: &tg.InputPeerEmpty{},
				})
				if err != nil {
					return err
				}

				var chats []tg.ChatClass
				var users []tg.UserClass

				switch r := res.(type) {
				case *tg.MessagesDialogs:
					chats = r.Chats
					users = r.Users
				case *tg.MessagesDialogsSlice:
					chats = r.Chats
					users = r.Users
				}

				searchLower := strings.ToLower(searchQuery)

				// Add "Saved Messages" as first option if no search
				if searchQuery == "" {
					choices = append(choices, fs.OptionExample{Value: "", Help: "Saved Messages (Default)"})
				}

				for _, c := range chats {
					var title, username string
					var id int64
					switch chat := c.(type) {
					case *tg.Chat:
						title = chat.Title
						id = chat.ID
					case *tg.Channel:
						title = chat.Title
						id = chat.ID
						username = chat.Username
					}

					if title == "" {
						continue
					}

					if searchQuery != "" {
						if !strings.Contains(strings.ToLower(title), searchLower) &&
							!strings.Contains(strings.ToLower(username), searchLower) {
							continue
						}
					}

					help := fmt.Sprintf("%s (ID: %d)", title, id)
					if username != "" {
						help += fmt.Sprintf(" [@%s]", username)
					}
					choices = append(choices, fs.OptionExample{Value: fmt.Sprintf("%d", id), Help: help})
				}

				for _, u := range users {
					if user, ok := u.(*tg.User); ok {
						if user.Self {
							continue
						}
						name := fmt.Sprintf("%s %s", user.FirstName, user.LastName)
						if searchQuery != "" {
							if !strings.Contains(strings.ToLower(name), searchLower) &&
								!strings.Contains(strings.ToLower(user.Username), searchLower) {
								continue
							}
						}
						help := fmt.Sprintf("User: %s (ID: %d)", name, user.ID)
						if user.Username != "" {
							help += fmt.Sprintf(" [@%s]", user.Username)
						}
						choices = append(choices, fs.OptionExample{Value: fmt.Sprintf("%d", user.ID), Help: help})
					}
				}

				return nil
			})
			errCh <- err
		}()

		if err := <-errCh; err != nil {
			return nil, fmt.Errorf("failed to fetch chats: %w", err)
		}

		if len(choices) == 0 {
			return fs.ConfigConfirm("chat_menu", true, "config_chat_retry", "No matching chats found. Try again?")
		}

		return fs.ConfigChooseExclusiveFixed("chat_id", "config_chat_select", "Select the chat to use:", choices)

	case "chat_id":
		m.Set("chat_id", config.Result)
		return nil, nil // Done

	case "chat_mode":
		switch config.Result {
		case "":
			m.Set("chat_id", "")
			return nil, nil // Done — use Saved Messages
		case "manual":
			return fs.ConfigGoto("chat_manual")
		case "search":
			return fs.ConfigGoto("chat_search")
		case "browse":
			return fs.ConfigGoto("chat_browse")
		}
		return fs.ConfigGoto("chat_menu")
	}

	return nil, fmt.Errorf("unknown state %q", config.State)
}

// Global channels for coordinating config state machine with gotd auth flow
var (
	configStateCh    = make(chan string)
	configCodeCh     = make(chan string)
	configPasswordCh = make(chan string)
	configErrCh      = make(chan error)
)

// configAuthenticator implements gotd UserAuthenticator to inject our interactive flow
type configAuthenticator struct {
	phone string
	m     configmap.Mapper
}

func (c *configAuthenticator) Phone(ctx context.Context) (string, error) {
	return c.phone, nil
}

func (c *configAuthenticator) Password(ctx context.Context) (string, error) {
	// Signal that we need a password
	configStateCh <- "password"

	// Wait for password from config state machine
	select {
	case password := <-configPasswordCh:
		return password, nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func (c *configAuthenticator) AcceptTermsOfService(ctx context.Context, tos tg.HelpTermsOfService) error {
	return nil
}

func (c *configAuthenticator) SignUp(ctx context.Context) (auth.UserInfo, error) {
	return auth.UserInfo{}, errors.New("sign up not supported via rclone config yet")
}

func (c *configAuthenticator) Code(ctx context.Context, sentCode *tg.AuthSentCode) (string, error) {
	// Signal that we need the code, but don't block forever if no one is listening
	select {
	case configStateCh <- "code":
	case <-ctx.Done():
		return "", ctx.Err()
	// Also timeout sending state if the config loop already advanced
	case <-time.After(1 * time.Second):
	}

	// Wait for code from config state machine
	select {
	case code := <-configCodeCh:
		return code, nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// Name of the remote (as passed into NewFs)
func (f *Fs) Name() string {
	return f.name
}

// Root of the remote (as passed into NewFs)
func (f *Fs) Root() string {
	return f.root
}

// String converts this Fs to a string
func (f *Fs) String() string {
	if f.root == "" {
		return fmt.Sprintf("telegram chat %s root", f.opt.ChatID)
	}
	return fmt.Sprintf("telegram chat %s path %s", f.opt.ChatID, f.root)
}

// resolvePeer resolves the configured chat_id into a tg.InputPeerClass
func (f *Fs) resolvePeer(ctx context.Context) error {
	if f.opt.ChatID == "" {
		f.peer = &tg.InputPeerSelf{}
		return nil
	}

	return f.pacer.Call(func() (bool, error) {
		// Try resolving as username if it starts with @
		if strings.HasPrefix(f.opt.ChatID, "@") {
			username := strings.TrimPrefix(f.opt.ChatID, "@")
			fs.Debugf(f, "API call: ContactsResolveUsername username=%q", username)
			res, err := f.tgClient.ContactsResolveUsername(ctx, &tg.ContactsResolveUsernameRequest{Username: username})
			if err != nil {
				return shouldRetry(err), err
			}

			// Convert PeerClass to InputPeerClass using returned users/chats
			switch p := res.Peer.(type) {
			case *tg.PeerUser:
				for _, u := range res.Users {
					if user, ok := u.(*tg.User); ok && user.ID == p.UserID {
						f.peer = &tg.InputPeerUser{UserID: user.ID, AccessHash: user.AccessHash}
						return false, nil
					}
				}
			case *tg.PeerChat:
				for _, c := range res.Chats {
					if chat, ok := c.(*tg.Chat); ok && chat.ID == p.ChatID {
						f.peer = &tg.InputPeerChat{ChatID: chat.ID}
						return false, nil
					}
				}
			case *tg.PeerChannel:
				for _, c := range res.Chats {
					if channel, ok := c.(*tg.Channel); ok && channel.ID == p.ChannelID {
						f.peer = &tg.InputPeerChannel{ChannelID: channel.ID, AccessHash: channel.AccessHash}
						return false, nil
					}
				}
			}
			return false, fmt.Errorf("failed to extract input peer from resolved username")
		}

		// Try numeric ID
		var id int64
		if _, err := fmt.Sscan(f.opt.ChatID, &id); err == nil {
			// Search in dialogs to find the peer with this ID
			// This is necessary because we need the AccessHash
			limit := 100
			for {
				fs.Debugf(f, "API call: MessagesGetDialogs limit=%d", limit)
				res, err := f.tgClient.MessagesGetDialogs(ctx, &tg.MessagesGetDialogsRequest{
					Limit:      limit,
					OffsetPeer: &tg.InputPeerEmpty{},
				})
				if err != nil {
					return shouldRetry(err), err
				}

				var dialogs []tg.DialogClass
				var chats []tg.ChatClass
				var users []tg.UserClass

				switch r := res.(type) {
				case *tg.MessagesDialogs:
					dialogs = r.Dialogs
					chats = r.Chats
					users = r.Users
				case *tg.MessagesDialogsSlice:
					dialogs = r.Dialogs
					chats = r.Chats
					users = r.Users
				}

				for _, u := range users {
					if user, ok := u.(*tg.User); ok && user.ID == id {
						f.peer = &tg.InputPeerUser{UserID: user.ID, AccessHash: user.AccessHash}
						return false, nil
					}
				}
				for _, c := range chats {
					switch chat := c.(type) {
					case *tg.Chat:
						if chat.ID == id {
							f.peer = &tg.InputPeerChat{ChatID: chat.ID}
							return false, nil
						}
					case *tg.Channel:
						if chat.ID == id {
							f.peer = &tg.InputPeerChannel{ChannelID: chat.ID, AccessHash: chat.AccessHash}
							return false, nil
						}
					}
				}

				if len(dialogs) < limit {
					break
				}
				// We'd need proper pagination here if we wanted to be robust,
				// but rclone backends usually assume the target is recently active or common.
				break
			}
		}

		return false, fmt.Errorf("could not resolve chat ID %q", f.opt.ChatID)
	})
}

// getMessages retrieves messages by ID, handling both regular and channel peers
func (f *Fs) getMessages(ctx context.Context, ids []int) (tg.MessagesMessagesClass, error) {
	inputMessages := make([]tg.InputMessageClass, len(ids))
	for i, id := range ids {
		inputMessages[i] = &tg.InputMessageID{ID: id}
	}

	switch p := f.peer.(type) {
	case *tg.InputPeerChannel:
		fs.Debugf(f, "API call: ChannelsGetMessages ids=%v", ids)
		return f.tgClient.ChannelsGetMessages(ctx, &tg.ChannelsGetMessagesRequest{
			Channel: &tg.InputChannel{
				ChannelID:  p.ChannelID,
				AccessHash: p.AccessHash,
			},
			ID: inputMessages,
		})
	default:
		fs.Debugf(f, "API call: MessagesGetMessages ids=%v", ids)
		return f.tgClient.MessagesGetMessages(ctx, inputMessages)
	}
}

// deleteMessages deletes messages by ID, handling both regular and channel peers
func (f *Fs) deleteMessages(ctx context.Context, ids []int) error {
	switch p := f.peer.(type) {
	case *tg.InputPeerChannel:
		fs.Debugf(f, "API call: ChannelsDeleteMessages ids=%v", ids)
		_, err := f.tgClient.ChannelsDeleteMessages(ctx, &tg.ChannelsDeleteMessagesRequest{
			Channel: &tg.InputChannel{
				ChannelID:  p.ChannelID,
				AccessHash: p.AccessHash,
			},
			ID: ids,
		})
		return err
	default:
		fs.Debugf(f, "API call: MessagesDeleteMessages ids=%v", ids)
		_, err := f.tgClient.MessagesDeleteMessages(ctx, &tg.MessagesDeleteMessagesRequest{
			ID:     ids,
			Revoke: true,
		})
		return err
	}
}

// Features returns the optional features of this Fs
func (f *Fs) Features() *fs.Features {
	return f.features
}

// Precision of the remote - Telegram uses second-level timestamps
func (f *Fs) Precision() time.Duration {
	return time.Second
}

// Hashes returns the supported hash sets
func (f *Fs) Hashes() hash.Set {
	return hash.Set(hash.SHA256)
}

// ------------------------------------------------------------
// Listing
// ------------------------------------------------------------

// newDefaultMiddlewares returns the default set of telegram.Middleware to apply
// to every RPC call: recovery (exponential backoff on transport errors) and
// retry (for known Telegram server-side internal errors).
// This mirrors the approach used by TDL (tclient/tclient.go).
func newDefaultMiddlewares(ctx context.Context) []telegram.Middleware {
	bo := backoff.NewExponentialBackOff()
	bo.Multiplier = 1.1
	bo.MaxElapsedTime = reconnectTimeout
	bo.MaxInterval = 10 * time.Second

	return []telegram.Middleware{
		// Recovery: retry any non-Telegram-business error (network failures, etc.)
		// with exponential backoff — stops only on context cancellation.
		telegram.MiddlewareFunc(func(next tg.Invoker) telegram.InvokeFunc {
			return func(rpcCtx context.Context, input bin.Encoder, output bin.Decoder) error {
				return backoff.RetryNotify(func() error {
					if err := next.Invoke(rpcCtx, input, output); err != nil {
						// Stop retrying if context is cancelled.
						select {
						case <-ctx.Done():
							return backoff.Permanent(err)
						case <-rpcCtx.Done():
							return backoff.Permanent(err)
						default:
						}
						// Only retry non-Telegram-business errors (transport/network).
						if _, ok := tgerr.As(err); ok {
							return backoff.Permanent(err)
						}
						return err
					}
					return nil
				}, bo, func(err error, d time.Duration) {
					fs.Debugf(nil, "telegram: connection recovery backoff %v: %v", d, err)
				})
			}
		}),
		// Retry: retry known internal Telegram server errors up to 5 times.
		telegram.MiddlewareFunc(func(next tg.Invoker) telegram.InvokeFunc {
			return func(rpcCtx context.Context, input bin.Encoder, output bin.Decoder) error {
				const maxRetries = 5
				for attempt := 0; attempt < maxRetries; attempt++ {
					if err := next.Invoke(rpcCtx, input, output); err != nil {
						if tgerr.Is(err, internalTGErrors...) {
							fs.Debugf(nil, "telegram: internal error retry %d/%d: %v", attempt+1, maxRetries, err)
							continue
						}
						return err
					}
					return nil
				}
				return fmt.Errorf("telegram: retry limit reached after %d attempts", maxRetries)
			}
		}),
	}
}

// shouldRetry returns true if the error indicates we should retry within the
// rclone pacer. This uses typed error inspection (via tgerr) rather than
// brittle string matching, and handles FLOOD_WAIT by respecting the delay.
func shouldRetry(err error) bool {
	if err == nil {
		return false
	}
	// Respect FLOOD_WAIT: the server told us to slow down.
	if _, ok := tgerr.AsFloodWait(err); ok {
		return true
	}
	// Retry well-known internal server errors.
	if tgerr.Is(err, internalTGErrors...) {
		return true
	}
	// Retry any non-Telegram-business error (network/transport issues).
	if _, ok := tgerr.As(err); !ok {
		return true
	}
	// Specific business errors that are retryable.
	if tgerr.IsCode(err, 500, 503) {
		return true
	}
	return false
}

// cacheGet looks up a file path in the in-memory cache.
// Returns the entry and true if found, nil and false otherwise.
func (f *Fs) cacheGet(filePath string) (*messageEntry, bool) {
	f.cacheMu.RLock()
	defer f.cacheMu.RUnlock()
	if f.msgCache == nil {
		return nil, false
	}
	e, ok := f.msgCache[filePath]
	return e, ok
}

// cachePut stores a file path → message entry mapping in the cache.
func (f *Fs) cachePut(filePath string, meta *api.FileMetadata, msgID int) {
	f.cacheMu.Lock()
	defer f.cacheMu.Unlock()
	if f.msgCache == nil {
		f.msgCache = make(map[string]*messageEntry)
	}
	f.msgCache[filePath] = &messageEntry{meta: meta, msgID: msgID}
}

// cacheDelete removes a file path from the cache.
func (f *Fs) cacheDelete(filePath string) {
	f.cacheMu.Lock()
	defer f.cacheMu.Unlock()
	delete(f.msgCache, filePath)
}

// cacheInvalidate clears the entire cache.
func (f *Fs) cacheInvalidate() {
	f.cacheMu.Lock()
	defer f.cacheMu.Unlock()
	f.msgCache = nil
	f.cacheBuilt = false
}

// listFn is called from list for each file found
type listFn func(remote string, meta *api.FileMetadata, msgID int, isDirectory bool) error

// list retrieves messages from Saved Messages filtering by directory prefix
func (f *Fs) list(ctx context.Context, directory string, recursive bool, fn listFn) error {
	offsetID := 0
	limit := 100
	seenDirs := make(map[string]bool)

	// adjust directory to have trailing slash for exact prefix matching unless empty
	dirPrefix := directory
	if dirPrefix != "" && !strings.HasSuffix(dirPrefix, "/") {
		dirPrefix += "/"
	}

	for {
		var messages []tg.MessageClass
		err := f.pacer.Call(func() (bool, error) {
			fs.Debugf(f, "API call: MessagesGetHistory limit=%d offsetID=%d", limit, offsetID)
			result, err := f.tgClient.MessagesGetHistory(ctx, &tg.MessagesGetHistoryRequest{
				Peer:     f.peer,
				Limit:    limit,
				OffsetID: offsetID,
			})
			if err != nil {
				return shouldRetry(err), err
			}

			switch result := result.(type) {
			case *tg.MessagesMessages:
				messages = result.Messages
			case *tg.MessagesMessagesSlice:
				messages = result.Messages
			case *tg.MessagesChannelMessages:
				messages = result.Messages
			default:
				return false, fmt.Errorf("unexpected response type for GetHistory: %T", result)
			}
			return false, nil
		})
		if err != nil {
			return err
		}

		if len(messages) == 0 {
			break
		}

		for _, msg := range messages {
			m, ok := msg.(*tg.Message)
			if !ok {
				continue
			}

			offsetID = m.ID // Update offset for next batch

			// Parse metadata from message text
			meta := api.DecodeMetadata(m.Message)
			if meta == nil {
				if !f.opt.NoMetadata {
					continue // not an rclone-managed message
				}
				// Handle non-metadata file
				media, ok := m.GetMedia()
				if !ok {
					continue
				}
				mediaDoc, ok := media.(*tg.MessageMediaDocument)
				if !ok {
					continue
				}
				doc, ok := mediaDoc.Document.(*tg.Document)
				if !ok {
					continue
				}
				fileName := ""
				for _, attr := range doc.Attributes {
					if f, ok := attr.(*tg.DocumentAttributeFilename); ok {
						fileName = f.FileName
						break
					}
				}
				if fileName == "" {
					continue
				}
				meta = &api.FileMetadata{
					Path:    fileName,
					Size:    doc.Size,
					ModTime: int64(m.Date),
				}
			}

			filePath := meta.Path

			// Filter by directory prefix
			if dirPrefix != "" {
				if !strings.HasPrefix(filePath, dirPrefix) && filePath != directory {
					continue
				}
			}

			// Remote path relative to current context
			remotePath := filePath
			if dirPrefix != "" && strings.HasPrefix(filePath, dirPrefix) {
				remotePath = filePath[len(dirPrefix):]
			}

			// If recursive=false, detect directories
			if !recursive {
				if dirName := parseDirectoryFromPath(remotePath); dirName != "" {
					fullDirName := dirName
					if directory != "" {
						fullDirName = path.Join(directory, dirName)
					}
					if !seenDirs[fullDirName] {
						seenDirs[fullDirName] = true
						err := fn(dirName, nil, 0, true)
						if err != nil {
							return err
						}
					}
					continue // skip files deep in subdirectory
				}
			}

			// Populate the in-memory cache with every file we see.
			f.cachePut(meta.Path, meta, m.ID)

			err := fn(remotePath, meta, m.ID, false)
			if err != nil {
				return err
			}
		}

		if len(messages) < limit {
			break
		}
	}

	// If we scanned the root directory (no prefix filter), mark the cache
	// as fully built so subsequent NewObject calls can skip the scan.
	if dirPrefix == "" {
		f.cacheMu.Lock()
		f.cacheBuilt = true
		f.cacheMu.Unlock()
	}

	return nil
}

// parseDirectoryFromPath checks if a relative file path contains a subdirectory.
// If it does, it returns the name of that immediate subdirectory.
// If it doesn't (it's a file in the current directory), it returns an empty string.
func parseDirectoryFromPath(remotePath string) string {
	slashIdx := strings.IndexByte(remotePath, '/')
	if slashIdx >= 0 {
		return remotePath[:slashIdx]
	}
	return ""
}

// List the objects and directories in dir into entries.
func (f *Fs) List(ctx context.Context, dir string) (entries fs.DirEntries, err error) {
	fullDir := dir
	if f.root != "" {
		if dir == "" {
			fullDir = f.root
		} else {
			fullDir = path.Join(f.root, dir)
		}
	}

	fullDir = f.opt.Enc.FromStandardPath(fullDir)

	err = f.list(ctx, fullDir, false, func(remote string, meta *api.FileMetadata, msgID int, isDirectory bool) error {
		if isDirectory {
			d := fs.NewDir(f.opt.Enc.ToStandardPath(remote), time.Time{})
			entries = append(entries, d)
			return nil
		}

		o := &Object{
			fs:        f,
			remote:    f.opt.Enc.ToStandardPath(remote),
			size:      meta.Size,
			modTime:   meta.GetModTime(),
			sha256sum: meta.SHA256,
			msgID:     msgID,
		}
		entries = append(entries, o)
		return nil
	})
	if err != nil {
		return nil, err
	}

	return entries, nil
}

// ListR lists the objects and directories of the Fs starting
// from dir recursively into out.
func (f *Fs) ListR(ctx context.Context, dir string, callback fs.ListRCallback) (err error) {
	fullDir := dir
	if f.root != "" {
		if dir == "" {
			fullDir = f.root
		} else {
			fullDir = path.Join(f.root, dir)
		}
	}

	fullDir = f.opt.Enc.FromStandardPath(fullDir)

	var entries fs.DirEntries
	err = f.list(ctx, fullDir, true, func(remote string, meta *api.FileMetadata, msgID int, isDirectory bool) error {
		o := &Object{
			fs:        f,
			remote:    f.opt.Enc.ToStandardPath(remote),
			size:      meta.Size,
			modTime:   meta.GetModTime(),
			sha256sum: meta.SHA256,
			msgID:     msgID,
		}
		entries = append(entries, o)
		return nil
	})
	if err != nil {
		return err
	}

	return callback(entries)
}

// newObject makes a half-constructed Object
func (f *Fs) newObject(remote string) *Object {
	return &Object{
		fs:     f,
		remote: remote,
	}
}

// NewObject finds the Object at remote. If it can't be found
// it returns the error fs.ErrorObjectNotFound.
func (f *Fs) NewObject(ctx context.Context, remote string) (fs.Object, error) {
	fullPath := remote
	if f.root != "" {
		fullPath = path.Join(f.root, remote)
	}
	fullPath = f.opt.Enc.FromStandardPath(fullPath)

	// Fast path: check the in-memory cache first.
	if entry, ok := f.cacheGet(fullPath); ok {
		return &Object{
			fs:        f,
			remote:    remote,
			size:      entry.meta.Size,
			modTime:   entry.meta.GetModTime(),
			sha256sum: entry.meta.SHA256,
			msgID:     entry.msgID,
		}, nil
	}

	// If the cache has been fully built (a complete list() already ran),
	// a cache miss means the file does not exist — no need to scan again.
	f.cacheMu.RLock()
	built := f.cacheBuilt
	f.cacheMu.RUnlock()
	if built {
		return nil, fs.ErrorObjectNotFound
	}

	// Slow path: scan messages to find the file.
	dir := path.Dir(fullPath)
	if dir == "." {
		dir = ""
	}

	var found *Object

	err := f.list(ctx, dir, false, func(remoteName string, meta *api.FileMetadata, msgID int, isDirectory bool) error {
		if isDirectory {
			return nil
		}
		if meta.Path == fullPath || remoteName == path.Base(fullPath) {
			found = &Object{
				fs:        f,
				remote:    remote,
				size:      meta.Size,
				modTime:   meta.GetModTime(),
				sha256sum: meta.SHA256,
				mimeType:  "",
				msgID:     msgID,
			}
			return errFound // short-circuit: stop scanning remaining messages
		}
		return nil
	})

	if err != nil && err != errFound {
		return nil, err
	}
	if found == nil {
		return nil, fs.ErrorObjectNotFound
	}
	return found, nil
}

// Put the object into the remote
func (f *Fs) Put(ctx context.Context, in io.Reader, src fs.ObjectInfo, options ...fs.OpenOption) (fs.Object, error) {
	o := f.newObject(src.Remote())
	return o, o.Update(ctx, in, src, options...)
}

// PutStream uploads to the remote path with the modTime given of indeterminate size
func (f *Fs) PutStream(ctx context.Context, in io.Reader, src fs.ObjectInfo, options ...fs.OpenOption) (fs.Object, error) {
	return f.Put(ctx, in, src, options...)
}

// Mkdir creates the directory in telegram (no-op since it's virtual)
func (f *Fs) Mkdir(ctx context.Context, dir string) error {
	return nil
}

// Rmdir deletes the directory in telegram if empty
func (f *Fs) Rmdir(ctx context.Context, dir string) error {
	fullDir := dir
	if f.root != "" {
		if dir == "" {
			fullDir = f.root
		} else {
			fullDir = path.Join(f.root, dir)
		}
	}
	fullDir = f.opt.Enc.FromStandardPath(fullDir)

	hasFiles := false
	err := f.list(ctx, fullDir, false, func(remote string, meta *api.FileMetadata, msgID int, isDirectory bool) error {
		hasFiles = true
		return errors.New("not empty")
	})
	if hasFiles {
		return fs.ErrorDirectoryNotEmpty
	}
	if err != nil && err.Error() != "not empty" {
		return err
	}
	return nil
}

// Purge deletes all the files and directories for a path.
// Invalidates the message cache since bulk deletions change the index.
func (f *Fs) Purge(ctx context.Context, dir string) error {
	fullDir := dir
	if f.root != "" {
		if dir == "" {
			fullDir = f.root
		} else {
			fullDir = path.Join(f.root, dir)
		}
	}
	fullDir = f.opt.Enc.FromStandardPath(fullDir)

	// Collect all message IDs to delete
	var msgIDs []int
	err := f.list(ctx, fullDir, true, func(remote string, meta *api.FileMetadata, msgID int, isDirectory bool) error {
		if !isDirectory && msgID > 0 {
			msgIDs = append(msgIDs, msgID)
		}
		return nil
	})
	if err != nil {
		return err
	}

	if len(msgIDs) == 0 {
		return nil
	}

	// Delete messages
	err = f.pacer.Call(func() (bool, error) {
		err := f.deleteMessages(ctx, msgIDs)
		if err != nil {
			return shouldRetry(err), err
		}
		return false, nil
	})
	if err == nil {
		// Invalidate the entire cache after a bulk delete.
		f.cacheInvalidate()
	}
	return err
}

// Copy src to this remote using server-side copy operations.
func (f *Fs) Copy(ctx context.Context, src fs.Object, remote string) (fs.Object, error) {
	srcObj, ok := src.(*Object)
	if !ok {
		return nil, fs.ErrorCantCopy
	}

	fullPath := remote
	if f.root != "" {
		fullPath = path.Join(f.root, remote)
	}
	fullPath = f.opt.Enc.FromStandardPath(fullPath)

	// Forward the message to copy server-side to Saved Messages
	var result tg.UpdatesClass
	err := f.pacer.Call(func() (bool, error) {
		var err error
		fs.Debugf(f, "API call: MessagesForwardMessages msgID=%d", srcObj.msgID)
		result, err = f.tgClient.MessagesForwardMessages(ctx, &tg.MessagesForwardMessagesRequest{
			FromPeer: f.peer,
			ToPeer:   f.peer,
			ID:       []int{srcObj.msgID},
			RandomID: []int64{time.Now().UnixNano()},
		})
		if err != nil {
			return shouldRetry(err), err
		}
		return false, nil
	})
	if err != nil {
		return nil, fmt.Errorf("server-side copy failed: %w", err)
	}

	// Extract the new message ID from updates
	var newMsgID int
	switch u := result.(type) {
	case *tg.Updates:
		for _, update := range u.Updates {
			if msgUpdate, ok := update.(*tg.UpdateNewMessage); ok {
				if msg, ok := msgUpdate.Message.(*tg.Message); ok {
					newMsgID = msg.ID

					// To update the caption we must re-send the media info
					// otherwise Telegram strips the file from the message.
					// We can use InputMediaDocument for this.
					var doc *tg.Document
					if d, ok := msg.Media.(*tg.MessageMediaDocument); ok {
						if d2, ok := d.Document.(*tg.Document); ok {
							doc = d2
						}
					}

					if doc == nil {
						// Fallback: try to reconstruct from srcObj if the forwarded message
						// update didn't contain the full media (though it usually does)
						return nil, errors.New("could not find document in forwarded message")
					}

					meta := &api.FileMetadata{
						Path:   fullPath,
						Size:   srcObj.size,
						SHA256: srcObj.sha256sum,
					}
					meta.SetModTime(srcObj.modTime)

					caption := ""
					if !f.opt.NoMetadata {
						caption = api.EncodeMetadata(meta)
					} else {
						caption = path.Base(fullPath)
					}

					f.pacer.Call(func() (bool, error) {
						fs.Debugf(f, "API call: MessagesEditMessage (copy caption update) msgID=%d", newMsgID)
						_, err := f.tgClient.MessagesEditMessage(ctx, &tg.MessagesEditMessageRequest{
							Peer: f.peer,
							ID:   newMsgID,
							Media: &tg.InputMediaDocument{
								ID: &tg.InputDocument{
									ID:            doc.ID,
									AccessHash:    doc.AccessHash,
									FileReference: doc.FileReference,
								},
							},
							Message: caption,
						})
						if err != nil {
							return shouldRetry(err), err
						}
						return false, nil
					})
				}
			}
		}
	}

	if newMsgID == 0 {
		return nil, errors.New("could not find new message ID after copy")
	}

	// Create the destination object
	dstObj := &Object{
		fs:        f,
		remote:    remote,
		size:      srcObj.size,
		modTime:   srcObj.modTime,
		mimeType:  srcObj.mimeType,
		sha256sum: srcObj.sha256sum,
		msgID:     newMsgID,
	}

	// Update the cache with the new copy.
	copyMeta := &api.FileMetadata{
		Path:   fullPath,
		Size:   srcObj.size,
		SHA256: srcObj.sha256sum,
	}
	copyMeta.SetModTime(srcObj.modTime)
	f.cachePut(fullPath, copyMeta, newMsgID)

	return dstObj, nil
}

// ------------------------------------------------------------
// Object methods
// ------------------------------------------------------------

// Fs returns the parent Fs
func (o *Object) Fs() fs.Info {
	return o.fs
}

// Return a string version
func (o *Object) String() string {
	if o == nil {
		return "<nil>"
	}
	return o.remote
}

// Remote returns the remote path
func (o *Object) Remote() string {
	return o.remote
}

// Hash returns the selected checksum of the file
func (o *Object) Hash(ctx context.Context, ty hash.Type) (string, error) {
	if ty != hash.SHA256 {
		return "", hash.ErrUnsupported
	}
	return o.sha256sum, nil
}

// Size returns the size of the object in bytes
func (o *Object) Size() int64 {
	return o.size
}

// ModTime returns the modification time of the object
func (o *Object) ModTime(ctx context.Context) time.Time {
	return o.modTime
}

// Storable returns if this object is storable
func (o *Object) Storable() bool {
	return true
}

// SetModTime sets the modification time of the Object
func (o *Object) SetModTime(ctx context.Context, modTime time.Time) error {
	if o.msgID == 0 {
		return errors.New("can't set mod time: object not fully initialized")
	}

	fullPath := o.remote
	if o.fs.root != "" {
		fullPath = path.Join(o.fs.root, o.remote)
	}
	fullPath = o.fs.opt.Enc.FromStandardPath(fullPath)

	meta := &api.FileMetadata{
		Path:   fullPath,
		Size:   o.size,
		SHA256: o.sha256sum,
	}
	meta.SetModTime(modTime)

	return o.fs.pacer.Call(func() (bool, error) {
		caption := ""
		if !o.fs.opt.NoMetadata {
			caption = api.EncodeMetadata(meta)
		} else {
			caption = path.Base(fullPath)
		}

		fs.Debugf(o, "API call: MessagesEditMessage (SetModTime) msgID=%d", o.msgID)
		_, err := o.fs.tgClient.MessagesEditMessage(ctx, &tg.MessagesEditMessageRequest{
			Peer:    o.fs.peer,
			ID:      o.msgID,
			Message: caption,
		})
		if err != nil {
			return shouldRetry(err), err
		}
		o.modTime = modTime
		return false, nil
	})
}

// startDownload launches a new UploadGetFile goroutine for the current
// tr.offset and tr.limit values. It must be called with tr.mu held.
//
// Any previously running goroutine must have already been stopped (via
// cancel()) and its pipe drained / closed before calling startDownload.
//
// Telegram API constraints handled here:
//   - upload.getFile requires the Offset to be a multiple of 4 KB.
//   - A single request must not cross a 1 MB internal storage boundary;
//     the Limit is therefore clamped to the remainder of the current 1 MB
//     block on every iteration.
func (tr *telegramReader) startDownload() {
	offset := tr.offset
	limit := tr.limit

	// 4 KB alignment: round offset down; remember how many leading bytes
	// we must discard from the first chunk ("padding").
	alignedOffset := (offset / 4096) * 4096
	padding := offset - alignedOffset

	fs.Debugf(tr.o, "telegramReader.startDownload: offset=%d, limit=%d, alignedOffset=%d, padding=%d",
		offset, limit, alignedOffset, padding)

	inputLocation := &tg.InputDocumentFileLocation{
		ID:            tr.doc.ID,
		AccessHash:    tr.doc.AccessHash,
		FileReference: tr.doc.FileReference,
	}

	// Create a child context so this goroutine can be cancelled independently.
	dlCtx, cancel := context.WithCancel(tr.ctx)
	tr.cancel = cancel

	pr, pw := io.Pipe()
	tr.pr = pr
	tr.pw = pw

	// Use the DC-aware client so transfers are routed to the file's storage DC.
	// If the pool is not yet initialized fall back to the default client.
	dcClient := tr.o.fs.tgClient
	if tr.o.fs.pool != nil {
		dcClient = tr.o.fs.pool.clientFor(dlCtx, tr.doc.DCID)
	}

	// Wrap in a takeout session if one is active, giving higher rate limits.
	// The takeout middleware wraps every RPC call in InvokeWithTakeoutRequest.
	if tr.o.fs.takeoutID != 0 {
		takeoutID := tr.o.fs.takeoutID
		dcClient = tg.NewClient(takeoutInvoker{
			inner:     dcClient.Invoker(),
			takeoutID: takeoutID,
		})
	}

	// For full sequential downloads (offset==0, limit==-1) use gotd's
	// downloader.Downloader.Parallel() for multi-threaded chunk fetching.
	if offset == 0 && limit < 0 && tr.o.size > 0 {
		numThreads := bestThreads(int(tr.o.size), tr.o.fs.opt.Threads)
		fs.Debugf(tr.o, "telegramReader: parallel download (dc=%d, threads=%d)", tr.doc.DCID, numThreads)

		go func() {
			// pipeWriterAt bridges io.WriterAt -> sequential pipe writes.
			// gotd writes chunks in offset order when called sequentially here.
			_, err := downloader.NewDownloader().
				WithPartSize(maxPartSizeDownload).
				Download(dcClient, inputLocation).
				WithThreads(numThreads).
				Stream(dlCtx, pw)
			if err != nil {
				pw.CloseWithError(err)
				return
			}
			pw.Close()
		}()
		return
	}

	// For partial/range downloads we fall back to the manual sequential loop.
	go func() {
		defer pw.Close()
		var written int64

		req := &tg.UploadGetFileRequest{
			Location: inputLocation,
			Offset:   alignedOffset,
			Precise:  true, // only requires 4 KB alignment, not the default 1 MB
		}

		for {
			// Check for cancellation before issuing the next RPC call.
			select {
			case <-dlCtx.Done():
				pw.CloseWithError(dlCtx.Err())
				return
			default:
			}

			// Clamp the request limit so it does not cross the next 1 MB boundary.
			// Telegram enforces that a single upload.getFile call stays within the
			// same 1 MB storage block.
			const maxChunkSize = 1024 * 1024
			req.Limit = maxChunkSize - int(req.Offset%maxChunkSize)

			var chunk tg.UploadFileClass
			err := tr.o.fs.pacer.Call(func() (bool, error) {
				var err error
				fs.Debugf(tr.o, "telegramReader: downloading chunk offset=%d limit=%d", req.Offset, req.Limit)
				chunk, err = dcClient.UploadGetFile(dlCtx, req)
				if err != nil {
					fs.Debugf(tr.o, "telegramReader: chunk download failed: %v", err)
					return shouldRetry(err), err
				}
				return false, nil
			})
			if err != nil {
				pw.CloseWithError(err)
				return
			}

			fileChunk, ok := chunk.(*tg.UploadFile)
			if !ok {
				pw.CloseWithError(errors.New("unexpected chunk type from UploadGetFile"))
				return
			}

			data := fileChunk.Bytes
			fs.Debugf(tr.o, "telegramReader: received %d bytes (tgOffset=%d)", len(data), req.Offset)

			// Advance Telegram offset by the actual number of raw bytes received,
			// BEFORE we trim padding or apply the caller's limit.
			req.Offset += int64(len(data))

			// Discard leading padding bytes produced by 4 KB downward alignment.
			if padding > 0 {
				if int64(len(data)) <= padding {
					// Entire chunk is padding; discard and keep going.
					padding -= int64(len(data))
					continue
				}
				data = data[padding:]
				padding = 0
			}

			// Clamp to the caller's requested limit.
			if limit > 0 && written+int64(len(data)) > limit {
				data = data[:limit-written]
			}

			if len(data) == 0 {
				// If Telegram returned an empty chunk it means EOF.
				if len(fileChunk.Bytes) == 0 {
					fs.Debugf(tr.o, "telegramReader: empty chunk — EOF")
					break
				}
				// Non-empty raw chunk was fully consumed as padding; continue.
				continue
			}

			n, err := pw.Write(data)
			if err != nil {
				// The reader end was closed (e.g. by RangeSeek or Close).
				fs.Debugf(tr.o, "telegramReader: pipe write failed: %v", err)
				return
			}

			written += int64(n)
			fs.Debugf(tr.o, "telegramReader: wrote %d bytes (total=%d)", n, written)

			if limit > 0 && written >= limit {
				fs.Debugf(tr.o, "telegramReader: limit reached (%d)", limit)
				break
			}

			// A short chunk means the server has no more data (EOF).
			if len(fileChunk.Bytes) < req.Limit {
				fs.Debugf(tr.o, "telegramReader: short chunk (%d < %d) — EOF", len(fileChunk.Bytes), req.Limit)
				break
			}
		}
	}()
}

// stopDownload cancels the running download goroutine and closes both ends of
// the pipe so the goroutine unblocks if it is currently blocked on pw.Write.
// Must be called with tr.mu held.
func (tr *telegramReader) stopDownload() {
	if tr.cancel != nil {
		tr.cancel()
		tr.cancel = nil
	}
	if tr.pw != nil {
		_ = tr.pw.CloseWithError(context.Canceled)
		tr.pw = nil
	}
	if tr.pr != nil {
		_ = tr.pr.CloseWithError(context.Canceled)
		tr.pr = nil
	}
}

// Read implements io.Reader. It starts the download lazily on the first call
// after Open or RangeSeek, then delegates directly to the pipe reader.
func (tr *telegramReader) Read(p []byte) (int, error) {
	tr.mu.Lock()
	if tr.closed {
		tr.mu.Unlock()
		return 0, errors.New("telegramReader: read on closed reader")
	}
	if tr.pr == nil {
		// Lazy start: first Read after Open or RangeSeek.
		tr.startDownload()
	}
	pr := tr.pr
	tr.mu.Unlock()

	// Read outside the lock so the download goroutine can make progress.
	return pr.Read(p)
}

// Close implements io.Closer. It stops any running download goroutine and
// frees associated resources.
func (tr *telegramReader) Close() error {
	tr.mu.Lock()
	defer tr.mu.Unlock()

	if tr.closed {
		return nil
	}
	tr.closed = true
	tr.stopDownload()
	return nil
}

// RangeSeek implements fs.RangeSeeker. It allows the VFS chunkedreader to
// reposition the stream without calling Object.Open() again, avoiding the
// MessagesGetMessages round-trip on every seek.
//
// whence must be io.SeekStart; io.SeekCurrent and io.SeekEnd are supported
// when the object size is known. A length of < 0 means "read until EOF".
func (tr *telegramReader) RangeSeek(ctx context.Context, offset int64, whence int, length int64) (int64, error) {
	tr.mu.Lock()
	defer tr.mu.Unlock()

	if tr.closed {
		return 0, errors.New("telegramReader: RangeSeek on closed reader")
	}

	size := tr.o.size

	// Resolve absolute position.
	var absOffset int64
	switch whence {
	case io.SeekStart:
		absOffset = offset
	case io.SeekCurrent:
		absOffset = tr.offset + offset
	case io.SeekEnd:
		if size < 0 {
			return 0, errors.New("telegramReader: SeekEnd not supported for unknown-size object")
		}
		absOffset = size + offset
	default:
		return 0, fmt.Errorf("telegramReader: invalid whence value %d", whence)
	}

	if absOffset < 0 {
		return 0, fmt.Errorf("telegramReader: seek to negative offset %d", absOffset)
	}
	if size >= 0 && absOffset > size {
		absOffset = size
	}

	fs.Debugf(tr.o, "telegramReader.RangeSeek: offset=%d whence=%d length=%d → absOffset=%d",
		offset, whence, length, absOffset)

	// Cancel the current download goroutine immediately.
	tr.stopDownload()

	// Update state; the new download goroutine will be started lazily on the
	// next Read call (matching the pattern used by chunkedreader/sequential.go).
	tr.offset = absOffset
	tr.limit = length

	return absOffset, nil
}

// Open an object for read.
//
// The returned io.ReadCloser also implements fs.RangeSeeker so that the VFS
// chunkedreader can seek within the stream without reopening it.
func (o *Object) Open(ctx context.Context, options ...fs.OpenOption) (io.ReadCloser, error) {
	if o.msgID == 0 {
		return nil, errors.New("can't open: object not fully initialized")
	}

	// Normalise RangeOption/SeekOption values:
	//   • converts end-relative ranges (Start < 0) to absolute byte offsets
	//   • replaces out-of-bounds ranges with NullOption on zero-size objects
	fs.FixRangeOption(options, o.size)

	// Parse the (now-normalised) options.
	var offset, limit int64 = 0, -1
	for _, option := range options {
		switch op := option.(type) {
		case *fs.RangeOption:
			offset, limit = op.Decode(o.size)
		case *fs.SeekOption:
			offset = op.Offset
		default:
			if option.Mandatory() {
				fs.Logf(o, "Unsupported mandatory option: %v", option)
			}
		}
	}

	fs.Debugf(o, "Open: offset=%d, limit=%d", offset, limit)

	// Fetch the document reference once; it is cached in telegramReader and
	// reused across all subsequent RangeSeek calls without extra RTTs.
	var doc *tg.Document
	err := o.fs.pacer.Call(func() (bool, error) {
		fs.Debugf(o, "API call: getMessages (Open) msgID=%d", o.msgID)
		msgs, err := o.fs.getMessages(ctx, []int{o.msgID})
		if err != nil {
			return shouldRetry(err), err
		}

		var messages []tg.MessageClass
		switch result := msgs.(type) {
		case *tg.MessagesMessages:
			messages = result.Messages
		case *tg.MessagesMessagesSlice:
			messages = result.Messages
		case *tg.MessagesChannelMessages:
			messages = result.Messages
		default:
			return false, errors.New("unexpected MessagesGetMessages response type")
		}

		for _, msg := range messages {
			m, ok := msg.(*tg.Message)
			if !ok {
				continue
			}
			media, ok := m.GetMedia()
			if !ok {
				continue
			}
			mediaDoc, ok := media.(*tg.MessageMediaDocument)
			if !ok {
				continue
			}
			d, ok := mediaDoc.Document.(*tg.Document)
			if !ok {
				continue
			}
			doc = d
			return false, nil
		}

		return false, errors.New("document not found in message")
	})
	if err != nil {
		return nil, err
	}

	tr := &telegramReader{
		ctx:    ctx,
		o:      o,
		doc:    doc,
		offset: offset,
		limit:  limit,
	}
	// pr is intentionally left nil here; startDownload is called lazily on
	// the first Read (or can be triggered immediately by the caller via Open).
	return tr, nil
}

// Update the object with the contents of the io.Reader, modTime and size
func (o *Object) Update(ctx context.Context, in io.Reader, src fs.ObjectInfo, options ...fs.OpenOption) error {
	size := src.Size()
	if size > maxFileSize {
		return fmt.Errorf("file size %d exceeds Telegram's maximum of %d bytes", size, maxFileSize)
	}

	fullPath := o.remote
	if o.fs.root != "" {
		fullPath = path.Join(o.fs.root, o.remote)
	}
	fullPath = o.fs.opt.Enc.FromStandardPath(fullPath)

	modTime := src.ModTime(ctx)
	// Calculate optimal part size (must be a divisor of 512KB for gotd constants)
	partSize := int(o.fs.opt.ChunkSize)
	if partSize <= 0 {
		partSize = 128 * 1024
	}

	// Telegram constant: max 3999 parts for saveBigFilePart.
	// For files > 2GB, we MUST use 1MB parts.
	// Since gotd's uploader.WithPartSize validates strictly (partSize <= 512KB),
	// we use a custom upload loop for files requiring 1MB parts.
	useCustomUpload := false
	if size > 3900*512*1024 { // ~1.9GB
		partSize = 1024 * 1024
		useCustomUpload = true
	} else if size > 3000*128*1024 { // > 375MB
		partSize = 512 * 1024
	}

	var data []byte
	var err error
	var uploaded tg.InputFileClass
	var sha256Hash string

	if useCustomUpload && size > 0 {
		fs.Debugf(o, "Using custom large-file uploader (size=%d, partSize=%d)", size, partSize)
		h := sha256.New()
		tr := io.TeeReader(in, h)

		fileID, _ := crypto.RandInt64(crypto.DefaultRand())
		totalParts := int((size + int64(partSize) - 1) / int64(partSize))

		for i := 0; i < totalParts; i++ {
			buf := make([]byte, partSize)
			n, readErr := io.ReadFull(tr, buf)
			if readErr != nil && readErr != io.ErrUnexpectedEOF && readErr != io.EOF {
				return fmt.Errorf("failed to read part %d: %w", i, readErr)
			}
			if n == 0 {
				break
			}

			err = o.fs.pacer.Call(func() (bool, error) {
				fs.Debugf(o, "API call: UploadSaveBigFilePart part=%d/%d", i, totalParts)
				_, err := o.fs.tgClient.UploadSaveBigFilePart(ctx, &tg.UploadSaveBigFilePartRequest{
					FileID:         fileID,
					FilePart:       i,
					FileTotalParts: totalParts,
					Bytes:          buf[:n],
				})
				return shouldRetry(err), err
			})
			if err != nil {
				return fmt.Errorf("failed to upload part %d: %w", i, err)
			}
		}

		sha256Hash = hex.EncodeToString(h.Sum(nil))
		uploaded = &tg.InputFileBig{
			ID:    fileID,
			Parts: totalParts,
			Name:  path.Base(fullPath),
		}
		fs.Debugf(o, "Custom upload finished, SHA256: %s", sha256Hash)
	} else if size < 0 {
		// Fallback for unknown size: buffer in memory
		// Use a fresh uploader to avoid any shared state issues.
		up := uploader.NewUploader(o.fs.tgClient).WithPartSize(partSize).WithThreads(o.fs.opt.Threads)

		fs.Debugf(o, "Starting upload of %q (unknown size, buffering)", fullPath)
		data, err = io.ReadAll(in)
		if err != nil {
			return fmt.Errorf("failed to read file data: %w", err)
		}
		size = int64(len(data))
		sum := sha256.Sum256(data)
		sha256Hash = hex.EncodeToString(sum[:])
		fs.Debugf(o, "Read %d bytes, SHA256: %s", size, sha256Hash)

		err = o.fs.pacer.Call(func() (bool, error) {
			uploaded, err = up.FromBytes(ctx, path.Base(fullPath), data)
			if err != nil {
				return shouldRetry(err), err
			}
			return false, nil
		})
	} else {
		// Standard streaming upload using gotd uploader (for files <= 2GB)
		if size == 0 {
			fs.Debugf(o, "Skipping upload of 0-byte file %q — Telegram requires at least 1 byte", fullPath)
			return nil
		}

		numThreads := bestThreads(int(size), o.fs.opt.Threads)
		up := uploader.NewUploader(o.fs.tgClient).WithPartSize(partSize).WithThreads(numThreads)
		fs.Debugf(o, "Starting streaming upload of %q (size=%d, partSize=%d, threads=%d)", fullPath, size, partSize, numThreads)

		h := sha256.New()
		tr := io.TeeReader(in, h)

		uploaded, err = up.Upload(ctx, uploader.NewUpload(path.Base(fullPath), tr, size))
		if err != nil {
			return fmt.Errorf("upload failed: %w", err)
		}

		sha256Hash = hex.EncodeToString(h.Sum(nil))
		fs.Debugf(o, "Upload finished, SHA256: %s", sha256Hash)
	}

	if err == nil {
		switch f := uploaded.(type) {
		case *tg.InputFile:
			fs.Debugf(o, "Uploaded as InputFile: ID=%d, Parts=%d", f.ID, f.Parts)
		case *tg.InputFileBig:
			fs.Debugf(o, "Uploaded as InputFileBig: ID=%d, Parts=%d", f.ID, f.Parts)
		}
	}

	if err != nil {
		return fmt.Errorf("upload failed: %w", err)
	}

	// Prepare metadata caption
	meta := &api.FileMetadata{
		Path:   fullPath,
		Size:   size,
		SHA256: sha256Hash,
	}
	meta.SetModTime(modTime)
	caption := ""
	if !o.fs.opt.NoMetadata {
		caption = api.EncodeMetadata(meta)
	} else {
		caption = path.Base(fullPath)
	}
	fs.Debugf(o, "Prepared caption: %s", caption)

	// Detect MIME type
	mimeType := fs.MimeType(ctx, src)
	if mimeType == "" {
		mimeType = "application/octet-stream"
	}
	fs.Debugf(o, "Detected MIME type: %s", mimeType)

	// Send as document message
	var sentMsg tg.UpdatesClass
	err = o.fs.pacer.Call(func() (bool, error) {
		fs.Debugf(o, "Sending MessagesSendMedia for %q with RandomID", path.Base(fullPath))
		sentMsg, err = o.fs.tgClient.MessagesSendMedia(ctx, &tg.MessagesSendMediaRequest{
			Peer: o.fs.peer,
			Media: &tg.InputMediaUploadedDocument{
				File:     uploaded,
				MimeType: mimeType,
				Attributes: []tg.DocumentAttributeClass{
					&tg.DocumentAttributeFilename{
						FileName: path.Base(fullPath),
					},
				},
			},
			Message:  caption,
			RandomID: time.Now().UnixNano(),
		})
		if err != nil {
			fs.Debugf(o, "MessagesSendMedia failed: %v", err)
			// If we get FILE_PARTS_INVALID, retrying SendMedia with same ID won't help
			if strings.Contains(err.Error(), "FILE_PARTS_INVALID") {
				return false, err
			}
			return shouldRetry(err), err
		}
		return false, nil
	})
	if err != nil {
		return fmt.Errorf("send media failed: %w", err)
	}

	// Store old msgID to delete it later (upload-then-delete for atomicity)
	oldMsgID := o.msgID

	// Extract the new message ID from the updates
	switch u := sentMsg.(type) {
	case *tg.Updates:
		for _, update := range u.Updates {
			if msgUpdate, ok := update.(*tg.UpdateNewMessage); ok {
				if msg, ok := msgUpdate.Message.(*tg.Message); ok {
					o.msgID = msg.ID
				}
			}
		}
	}

	// Delete old message if it exists
	if oldMsgID > 0 {
		_ = o.fs.pacer.Call(func() (bool, error) {
			err := o.fs.deleteMessages(ctx, []int{oldMsgID})
			return shouldRetry(err), err
		})
	}

	// Update object fields
	o.size = size
	o.modTime = modTime
	o.mimeType = mimeType
	o.sha256sum = sha256Hash

	// Update the cache with the new message entry.
	o.fs.cachePut(fullPath, meta, o.msgID)

	return nil
}

// Remove an object
func (o *Object) Remove(ctx context.Context) error {
	if o.msgID == 0 {
		return errors.New("can't remove: object not fully initialized")
	}

	err := o.fs.pacer.Call(func() (bool, error) {
		fs.Debugf(o, "API call: deleteMessages (Remove) msgID=%d", o.msgID)
		err := o.fs.deleteMessages(ctx, []int{o.msgID})
		if err != nil {
			return shouldRetry(err), err
		}
		return false, nil
	})
	if err == nil {
		// Remove the deleted file from the cache.
		fullPath := o.remote
		if o.fs.root != "" {
			fullPath = path.Join(o.fs.root, o.remote)
		}
		fullPath = o.fs.opt.Enc.FromStandardPath(fullPath)
		o.fs.cacheDelete(fullPath)
	}
	return err
}

// MimeType of an Object if known, "" otherwise
func (o *Object) MimeType(ctx context.Context) string {
	return o.mimeType
}

// ID returns the object ID
func (o *Object) ID() string {
	return fmt.Sprintf("%d", o.msgID)
}

// Check the interfaces are satisfied
var (
	_ fs.Fs          = &Fs{}
	_ fs.Purger      = &Fs{}
	_ fs.Copier      = &Fs{}
	_ fs.PutStreamer = &Fs{}
	_ fs.ListRer     = &Fs{}
	_ fs.Object      = &Object{}
	_ fs.MimeTyper   = &Object{}
	_ fs.IDer        = &Object{}

	// telegramReader must satisfy io.ReadCloser and fs.RangeSeeker so that the
	// VFS chunkedreader (fs/chunkedreader/sequential.go) can call RangeSeek
	// directly instead of reopening the object on every seek.
	_ io.ReadCloser  = &telegramReader{}
	_ fs.RangeSeeker = &telegramReader{}
)
