package main

// Browser sign-in (--login browser).
//
// A node without credentials, or whose key has expired, gets a login page
// from the control server instead of needing an auth key: tsnet asks for one
// by itself, and this file hands it to the app (open_url event) and waits
// until the user is done. The node's identity stays in the state dir, so the
// page is shown once per machine and again only when the key expires.

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tsnet"
)

const (
	// startTimeout bounds a start that needs no user.
	startTimeout = 60 * time.Second
	// loginTimeout bounds one browser sign-in.
	loginTimeout = 5 * time.Minute
	// loginPageWait is how long a node that must sign in may take to get its
	// login page before it is asked for again.
	loginPageWait = 3 * time.Second
)

// signIn is the state of the browser sign-in of one node.
type signIn struct {
	lc   *local.Client
	emit func(v any)
	// expired is called when the running node needs a sign-in nobody is
	// doing; it ends the process.
	expired func()

	mu       sync.Mutex
	renewal  int   // number of the renewal under way, 0 = none
	renewals int   // how many there were
	expires  int64 // last key expiry reported, unix seconds
	told     bool  // expires was reported at all
}

// up is tsnet's Up with the sign-in: it returns once the node runs.
func (s *signIn) up(srv *tsnet.Server) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w, err := s.lc.WatchIPNBus(ctx, ipn.NotifyInitialState)
	if err != nil {
		return err
	}
	defer w.Close()

	type item struct {
		n   ipn.Notify
		err error
	}
	notes := make(chan item)
	go func() {
		for {
			n, err := w.Next()
			select {
			case notes <- item{n, err}:
			case <-ctx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()

	deadline := time.NewTimer(startTimeout)
	defer deadline.Stop()
	askPage := time.NewTimer(time.Hour)
	askPage.Stop()
	defer askPage.Stop()
	state, page := ipn.NoState, ""
	for {
		select {
		case <-deadline.C:
			return upTimeout(state, page != "")
		case <-askPage.C:
			if state == ipn.NeedsLogin && page == "" {
				if err := s.lc.StartLoginInteractive(ctx); err != nil {
					return fmt.Errorf("ask for the login page: %w", err)
				}
			}
		case it := <-notes:
			if it.err != nil {
				return it.err
			}
			if it.n.ErrMessage != nil {
				return errors.New(*it.n.ErrMessage)
			}
			if u := it.n.BrowseToURL; u != nil && *u != "" && *u != page {
				page = *u
				s.emit(map[string]any{"event": "open_url", "url": page})
				deadline.Reset(loginTimeout)
			}
			if it.n.State == nil {
				continue
			}
			state = *it.n.State
			switch state {
			case ipn.NeedsLogin:
				askPage.Reset(loginPageWait)
			case ipn.Running:
				// Up returns at once now; it also clears a serve
				// configuration left in the state dir.
				uctx, ucancel := context.WithTimeout(ctx, startTimeout)
				defer ucancel()
				_, err := srv.Up(uctx)
				return err
			default:
				if page != "" && state != ipn.NoState {
					// Signed in: the rest needs no user any more. Told before
					// ready, for this machine is a device of the tailnet now,
					// also when the start fails (one waiting for approval).
					page = ""
					s.emit(map[string]any{"event": "login", "expires": 0})
					deadline.Reset(startTimeout)
				}
			}
		}
	}
}

// upTimeout says what a start that took too long was waiting for.
func upTimeout(state ipn.State, pageShown bool) error {
	switch {
	case state == ipn.NeedsMachineAuth:
		return errors.New("this device waits for an administrator's approval in the tailnet")
	case pageShown:
		return errors.New("the sign-in timed out (no answer from the browser)")
	case state == ipn.NeedsLogin:
		return errors.New("the control server sent no login page")
	default:
		return fmt.Errorf("the node did not come up within %s (state %s)", startTimeout, state)
	}
}

// watch follows a running node: a renewal's login page goes to the app, and
// the end of the sign-in ends the node.
func (s *signIn) watch(ctx context.Context) {
	for ctx.Err() == nil {
		w, err := s.lc.WatchIPNBus(ctx, ipn.NotifyInitialState)
		if err != nil {
			time.Sleep(time.Second)
			continue
		}
		page, pageOf := "", 0
		for {
			n, err := w.Next()
			if err != nil {
				break
			}
			// A renewal given up leaves its page valid, and the next one gets
			// the same address: new is what this renewal has not shown.
			if u, r := n.BrowseToURL, s.renewing(); u != nil && *u != "" && r != 0 && (*u != page || r != pageOf) {
				page, pageOf = *u, r
				s.emit(map[string]any{"event": "open_url", "url": page})
			}
			if n.State != nil && *n.State == ipn.NeedsLogin && s.renewing() == 0 {
				s.expired()
			}
		}
		_ = w.Close()
	}
}

// noRenewalSince returns a check that no renewal is open now and none was
// since this call: a state read in between can be from before it went through.
func (s *signIn) noRenewalSince() func() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	open, count := s.renewal != 0, s.renewals
	return func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return !open && s.renewal == 0 && s.renewals == count
	}
}

func (s *signIn) renewing() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.renewal
}

// report sends the node key's expiry when it changed (0 = never expires). It
// also looks whether the node still runs, in case watch missed the end.
func (s *signIn) report(ctx context.Context) {
	quiet := s.noRenewalSince()
	st, err := s.lc.StatusWithoutPeers(ctx)
	if err != nil {
		return
	}
	if st.BackendState == ipn.NeedsLogin.String() && quiet() {
		s.expired()
	}
	exp := expiryOf(st)
	s.mu.Lock()
	same := s.told && exp == s.expires
	s.expires, s.told = exp, true
	s.mu.Unlock()
	if !same {
		s.emit(map[string]any{"event": "login", "expires": exp})
	}
}

func (s *signIn) keyExpiry(ctx context.Context) (int64, error) {
	st, err := s.lc.StatusWithoutPeers(ctx)
	if err != nil {
		return 0, err
	}
	return expiryOf(st), nil
}

func expiryOf(st *ipnstate.Status) int64 {
	if st.Self == nil || st.Self.KeyExpiry == nil || st.Self.KeyExpiry.IsZero() {
		return 0
	}
	return st.Self.KeyExpiry.Unix()
}

// renew answers one login command: a new sign-in while the node runs. Never
// fatal, a failure leaves the node on its current key.
func (s *signIn) renew(ctx context.Context, id string) {
	s.mu.Lock()
	if s.renewal != 0 {
		s.mu.Unlock()
		s.emit(map[string]any{"event": "login", "id": id, "error": "a sign-in is already open in the browser"})
		return
	}
	s.renewals++
	s.renewal = s.renewals
	s.mu.Unlock()
	exp, err := s.renewKey(ctx)
	s.mu.Lock()
	s.renewal = 0
	if err == nil {
		s.expires = exp
	}
	s.mu.Unlock()
	if err != nil {
		s.emit(map[string]any{"event": "login", "id": id, "error": err.Error()})
		// The key can have run out during the renewal, which watch leaves to
		// this. Read now that watch looks again, so no moment is missed.
		sctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if st, serr := s.lc.StatusWithoutPeers(sctx); serr == nil && st.BackendState == ipn.NeedsLogin.String() && s.renewing() == 0 {
			s.expired()
		}
		return
	}
	s.emit(map[string]any{"event": "login", "id": id, "expires": exp})
}

func (s *signIn) renewKey(ctx context.Context) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, loginTimeout)
	defer cancel()
	before, err := s.nodeKey(ctx)
	if err != nil {
		return 0, err
	}
	if err := s.lc.StartLoginInteractive(ctx); err != nil {
		return 0, err
	}
	// The sign-in gives the node a new key; the running state says nothing,
	// it can stay the same throughout.
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return 0, errors.New("the sign-in timed out (no answer from the browser)")
		case <-t.C:
			if k, err := s.nodeKey(ctx); err == nil && k != before {
				return s.keyExpiry(ctx)
			}
		}
	}
}

// nodeKey is the node's current public key while it runs, an error otherwise.
func (s *signIn) nodeKey(ctx context.Context) (string, error) {
	st, err := s.lc.StatusWithoutPeers(ctx)
	if err != nil {
		return "", err
	}
	if st.BackendState != ipn.Running.String() || st.Self == nil {
		return "", fmt.Errorf("the node is not running (%s)", st.BackendState)
	}
	return st.Self.PublicKey.String(), nil
}

// signOut removes this machine from the tailnet (--logout).
func signOut(srv *tsnet.Server) error {
	lc, err := srv.LocalClient()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return lc.Logout(ctx)
}
