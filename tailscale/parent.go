package main

import (
	"io"
	"sync"
)

// parent is the app at the other end of stdin. It is read from the start of
// the process: a sign-in can wait minutes for the browser, and an app that is
// gone by then must not leave it waiting (and holding the callback port).
type parent struct {
	mu     sync.Mutex
	handle func(cmd, id string) // nil until the tunnel is up
	queued [][2]string          // commands that came before that
	gone   chan struct{}
}

// maxQueued bounds the commands kept for serve.
const maxQueued = 64

// followParent starts reading. Until serve is called, commands wait for it
// and the end of stdin ends the process.
func followParent(r io.Reader, exit func()) *parent {
	p := &parent{gone: make(chan struct{})}
	go func() {
		readCommands(r, func(cmd, id string) {
			p.mu.Lock()
			h := p.handle
			if h == nil && len(p.queued) < maxQueued {
				p.queued = append(p.queued, [2]string{cmd, id})
			}
			p.mu.Unlock()
			if h != nil {
				h(cmd, id)
			}
		})
		p.mu.Lock()
		starting := p.handle == nil
		close(p.gone)
		p.mu.Unlock()
		if starting {
			exit()
		}
	}()
	return p
}

// serve hands commands to fn and returns when stdin ends.
func (p *parent) serve(fn func(cmd, id string)) {
	p.mu.Lock()
	p.handle = fn
	queued := p.queued
	p.queued = nil
	p.mu.Unlock()
	for _, c := range queued {
		fn(c[0], c[1])
	}
	<-p.gone
}
