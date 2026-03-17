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
	"time"

	"github.com/gotd/td/crypto"
	"github.com/gotd/td/session"
	"github.com/gotd/td/telegram"
	"github.com/gotd/td/telegram/auth"
	"github.com/gotd/td/telegram/uploader"
	"github.com/gotd/td/tg"
	"go.uber.org/zap"

	"github.com/rclone/rclone/backend/telegram/api"
	"github.com/rclone/rclone/fs"
	"github.com/rclone/rclone/fs/config"
	"github.com/rclone/rclone/fs/config/configmap"
	"github.com/rclone/rclone/fs/config/configstruct"
	"github.com/rclone/rclone/fs/hash"
	"github.com/rclone/rclone/lib/encoder"
	"github.com/rclone/rclone/lib/pacer"
)

const (
	minSleep      = 100 * time.Millisecond
	maxSleep      = 30 * time.Second
	decayConstant = 1                  // bigger = slower decay, exponential
	maxFileSize   = 2000 * 1024 * 1024 // 2 GB Telegram limit
)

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
				Help:     "Telegram Chat ID or Username.\n\nDefaults to 'Saved Messages' if blank. Can be a numeric ID or a @username.",
				Advanced: true,
			},
			{
				Name:     "no_metadata",
				Help:     "Disable rclone metadata in message captions.\n\nFiles will be listed by their Telegram filename. Directories are not supported in this mode.",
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
	AppID     int                  `config:"api_id"`
	AppHash   string               `config:"api_hash"`
	Phone     string               `config:"phone"`
	Password  string               `config:"password"`
	Session   string               `config:"session"`
	ChunkSize fs.SizeSuffix        `config:"chunk_size"`
	Enc       encoder.MultiEncoder `config:"encoding"`
	ChatID    string               `config:"chat_id"`
	NoMetadata bool                `config:"no_metadata"`
}

// Fs represents a remote telegram server (using Saved Messages)
type Fs struct {
	name     string            // name of this remote
	root     string            // the path we are working on if any
	opt      Options           // parsed options
	ci       *fs.ConfigInfo    // global config
	features *fs.Features      // optional features
	client   *telegram.Client  // gotd/td client
	tgClient *tg.Client        // Telegram RPC caller
	pacer    *fs.Pacer         // pacer for rate limiting
	peer     tg.InputPeerClass // Resolved peer for storage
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

	ci := fs.GetConfig(ctx)

	f := &Fs{
		name:  name,
		opt:   *opt,
		ci:    ci,
		pacer: fs.NewPacer(ctx, pacer.NewDefault(pacer.MinSleep(minSleep), pacer.MaxSleep(maxSleep), pacer.DecayConstant(decayConstant))),
	}
	f.setRoot(root)

	f.features = (&fs.Features{
		ReadMimeType: true,
		SlowHash:     true,
	}).Fill(ctx, f)

	// Set up session storage
	sessionStorage := &configSessionStorage{m: m}

	// Create the Telegram client
	f.client = telegram.NewClient(opt.AppID, opt.AppHash, telegram.Options{
		SessionStorage: sessionStorage,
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

// connect establishes the client connection and verifies authentication
func (f *Fs) connect(ctx context.Context) error {
	ch := make(chan error, 1)

	bgCtx, cancel := context.WithCancel(context.Background())
	f.features.Shutdown = func(ctx context.Context) error {
		cancel()
		return nil
	}

	go func() {
		err := f.client.Run(bgCtx, func(cCtx context.Context) error {
			f.tgClient = f.client.API()

			status, err := f.client.Auth().Status(cCtx)
			if err != nil {
				ch <- fmt.Errorf("auth status: %w", err)
				return err
			}

			if !status.Authorized {
				ch <- errors.New("not authenticated. Please run `rclone config reconnect telegram:` to authenticate")
				return nil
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

	// Create a debug logger for gotd to trace why OTP isn't sent
	log, _ := zap.NewDevelopment()

	client := telegram.NewClient(appID, appHash, telegram.Options{
		SessionStorage: sessionStorage,
		Logger:         log,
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
			errCh <- flowErr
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
					choices = append(choices, fs.OptionExample{Value: "self", Help: "Saved Messages (Default)"})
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
		val := config.Result
		if val == "self" {
			val = ""
		}
		m.Set("chat_id", val)
		return nil, nil // Done

	case "chat_mode":
		switch config.Result {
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
		// If we get the code, notify state machine we're proceeding
		go func() {
			// Small delay so SignIn/Password returns before we jump past the wait barrier
			time.Sleep(1 * time.Second)
			select {
			case configStateCh <- "done":
			default:
			}
		}()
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
		return f.tgClient.ChannelsGetMessages(ctx, &tg.ChannelsGetMessagesRequest{
			Channel: &tg.InputChannel{
				ChannelID:  p.ChannelID,
				AccessHash: p.AccessHash,
			},
			ID: inputMessages,
		})
	default:
		return f.tgClient.MessagesGetMessages(ctx, inputMessages)
	}
}

// deleteMessages deletes messages by ID, handling both regular and channel peers
func (f *Fs) deleteMessages(ctx context.Context, ids []int) error {
	switch p := f.peer.(type) {
	case *tg.InputPeerChannel:
		_, err := f.tgClient.ChannelsDeleteMessages(ctx, &tg.ChannelsDeleteMessagesRequest{
			Channel: &tg.InputChannel{
				ChannelID:  p.ChannelID,
				AccessHash: p.AccessHash,
			},
			ID: ids,
		})
		return err
	default:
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

// shouldRetry returns true if the error indicates we should retry
func shouldRetry(err error) bool {
	if err == nil {
		return false
	}
	// Handle Telegram flood wait errors
	errStr := err.Error()
	return strings.Contains(errStr, "FLOOD_WAIT") ||
		strings.Contains(errStr, "TIMEOUT") ||
		strings.Contains(errStr, "connection") ||
		strings.Contains(errStr, "Too Many Requests")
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

			err := fn(remotePath, meta, m.ID, false)
			if err != nil {
				return err
			}
		}

		if len(messages) < limit {
			break
		}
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
	dir := path.Dir(fullPath)
	if dir == "." {
		dir = ""
	}

	// Search for the file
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
		}
		return nil
	})

	if err != nil {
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

// Purge deletes all the files and directories for a path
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

// Open an object for read
func (o *Object) Open(ctx context.Context, options ...fs.OpenOption) (io.ReadCloser, error) {
	if o.msgID == 0 {
		return nil, errors.New("can't open: object not fully initialized")
	}

	// Get the message to extract the document
	var doc *tg.Document

	err := o.fs.pacer.Call(func() (bool, error) {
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
			return false, errors.New("unexpected response type")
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

	// Handle range requests
	var offset, limit int64
	for _, option := range options {
		switch op := option.(type) {
		case *fs.RangeOption:
			offset = op.Start
			if op.End >= 0 {
				limit = op.End - op.Start + 1
			}
		case *fs.SeekOption:
			offset = op.Offset
		}
	}

	// Telegram's upload.getFile requires offset and limit to be multiples of 4KB.
	alignedOffset := (offset / 4096) * 4096
	padding := offset - alignedOffset

	fs.Debugf(o, "Open: offset=%d, limit=%d, alignedOffset=%d, padding=%d", offset, limit, alignedOffset, padding)

	// Create input file location for download
	inputLocation := &tg.InputDocumentFileLocation{
		ID:            doc.ID,
		AccessHash:    doc.AccessHash,
		FileReference: doc.FileReference,
	}

	pr, pw := io.Pipe()

	go func() {
		defer pw.Close()
		var written int64

		// We use UploadGetFile directly to support ranges/offsets
		req := &tg.UploadGetFileRequest{
			Location: inputLocation,
			Offset:   alignedOffset,
			Precise:  true, // Relax server-side checks to only require 4KB alignment
		}

		for {
			// Telegram stores files in 1MB chunks internally and enforces that a single
			// request CANNOT cross a 1MB boundary. Since rclone makes random range seeks
			// to arbitrary 4KB-aligned offsets, we must clamp the Limit so it doesn't
			// extend past the next 1MB boundary.
			const maxChunkSize = 1024 * 1024
			req.Limit = maxChunkSize - int(req.Offset%maxChunkSize)

			var chunk tg.UploadFileClass
			err := o.fs.pacer.Call(func() (bool, error) {
				var err error
				fs.Debugf(o, "Downloading chunk: offset=%d, limit=%d, precise=%v", req.Offset, req.Limit, req.Precise)
				chunk, err = o.fs.tgClient.UploadGetFile(ctx, req)
				if err != nil {
					fs.Debugf(o, "Download chunk failed: %v", err)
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
				pw.CloseWithError(errors.New("unexpected chunk type"))
				return
			}

			bytes := fileChunk.Bytes
			fs.Debugf(o, "Received %d bytes from Telegram (offset=%d)", len(bytes), req.Offset)

			// Increment Telegram offset by the actual amount received BEFORE trimming
			req.Offset += int64(len(bytes))

			// Handle initial padding (rounding down the offset)
			if padding > 0 {
				fs.Debugf(o, "Handling padding: received=%d, padding=%d", len(bytes), padding)
				if int64(len(bytes)) <= padding {
					padding -= int64(len(bytes))
					fs.Debugf(o, "Padding fully consumes chunk. Remaining padding=%d", padding)
					continue
				}
				bytes = bytes[padding:]
				fs.Debugf(o, "Padding partially consumes chunk. Remaining bytes=%d", len(bytes))
				padding = 0
			}

			// Adjust bytes exactly to limit if set
			if limit > 0 && written+int64(len(bytes)) > limit {
				bytes = bytes[:limit-written]
			}

			if len(bytes) == 0 {
				// We might have more if we just skipped padding and len(bytes) == padding
				// but req.Offset was incremented.
				// If the chunk from Telegram was empty, we are done.
				if len(fileChunk.Bytes) == 0 {
					fs.Debugf(o, "Breaking download loop: received empty chunk from Telegram")
					break
				}
				continue
			}

			n, err := pw.Write(bytes)
			if err != nil {
				fs.Debugf(o, "Pipe write failed: %v", err)
				return
			}

			written += int64(n)
			fs.Debugf(o, "Wrote %d bytes to pipe (total written=%d)", n, written)

			if limit > 0 && written >= limit {
				fs.Debugf(o, "Breaking download loop: reached limit (written=%d, limit=%d)", written, limit)
				break
			}

			// If we received less than we asked for, it's the end of the file
			if len(fileChunk.Bytes) < req.Limit {
				fs.Debugf(o, "Breaking download loop: received less than requested (received=%d, requested=%d)", len(fileChunk.Bytes), req.Limit)
				break
			}
		}
	}()

	return pr, nil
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
		up := uploader.NewUploader(o.fs.tgClient).WithPartSize(partSize)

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

		up := uploader.NewUploader(o.fs.tgClient).WithPartSize(partSize)
		fs.Debugf(o, "Starting streaming upload of %q (size=%d, partSize=%d)", fullPath, size, partSize)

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

	return nil
}

// Remove an object
func (o *Object) Remove(ctx context.Context) error {
	if o.msgID == 0 {
		return errors.New("can't remove: object not fully initialized")
	}

	return o.fs.pacer.Call(func() (bool, error) {
		err := o.fs.deleteMessages(ctx, []int{o.msgID})
		if err != nil {
			return shouldRetry(err), err
		}
		return false, nil
	})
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
)
