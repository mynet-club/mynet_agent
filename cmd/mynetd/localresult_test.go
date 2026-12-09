package main

import (
	"context"
	"errors"
	"testing"

	"github.com/mynet-club/mynet_agent/mynetd/commands"
)

func TestLocalResultReporter_ReportsSuccess(t *testing.T) {
	var got commands.Result
	report := func(_ context.Context, res commands.Result) error {
		got = res
		return nil
	}
	fn := localResultReporter(report)
	fn("c1", true, "config refreshed", "lua")
	if got.ID != "c1" || !got.OK {
		t.Fatalf("got %+v", got)
	}
	if got.Stdout != "config refreshed" {
		t.Fatalf("stdout=%q", got.Stdout)
	}
	if got.Stderr != "executor=lua" {
		t.Fatalf("stderr=%q", got.Stderr)
	}
}

func TestLocalResultReporter_ReportsFailure(t *testing.T) {
	var got commands.Result
	report := func(_ context.Context, res commands.Result) error {
		got = res
		return nil
	}
	fn := localResultReporter(report)
	fn("c2", false, "mynet binary not found", "lua")
	if got.OK {
		t.Fatal("expected failure")
	}
	if got.Error != "mynet binary not found" {
		t.Fatalf("error=%q", got.Error)
	}
}

func TestLocalResultReporter_NilReportDoesNotPanic(t *testing.T) {
	fn := localResultReporter(nil)
	fn("c3", true, "ok", "lua") // 不应 panic
}

func TestLocalResultReporter_PropagatesReportError(t *testing.T) {
	// 上报失败不得 panic；由 logger 记录。这里只验证回调仍被调用且不吞。
	called := false
	report := func(_ context.Context, _ commands.Result) error {
		called = true
		return errors.New("transport down")
	}
	fn := localResultReporter(report)
	fn("c4", false, "x", "mynet")
	if !called {
		t.Fatal("report should be called even if it errors")
	}
}
