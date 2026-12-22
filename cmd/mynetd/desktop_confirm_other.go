//go:build !darwin && !windows && !linux

package main

import (
	"context"
	"net/http"
)

func confirmDesktopUpdate(context.Context, string) error { return http.ErrNotSupported }
