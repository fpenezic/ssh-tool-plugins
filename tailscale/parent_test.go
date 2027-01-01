package main

import (
	"io"
	"testing"
	"time"
)

func serving(p *parent) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.handle != nil
}

func TestFollowParent(t *testing.T) {
	r, w := io.Pipe()
	exited := make(chan struct{})
	p := followParent(r, func() { close(exited) })
	got := make(chan string, 4)
	_, _ = w.Write([]byte("{\"cmd\":\"early\",\"id\":\"1\"}\n"))
	done := make(chan struct{})
	go func() { p.serve(func(cmd, id string) { got <- cmd + ":" + id }); close(done) }()
	for !serving(p) {
		time.Sleep(time.Millisecond)
	}
	if c := <-got; c != "early:1" {
		t.Errorf("a command sent before the tunnel was up: got %q", c)
	}
	_, _ = w.Write([]byte("{\"cmd\":\"login\",\"id\":\"4\"}\n"))
	if c := <-got; c != "login:4" {
		t.Errorf("got %q", c)
	}
	w.Close()
	<-done
	select {
	case <-exited:
		t.Error("a tunnel that is up shuts down by itself, not by exit")
	case <-time.After(50 * time.Millisecond):
	}

	r, w = io.Pipe()
	exited = make(chan struct{})
	followParent(r, func() { close(exited) })
	w.Close()
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		t.Error("the app is gone, the sign-in still waits")
	}
}
