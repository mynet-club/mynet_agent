package utils

import (
	"errors"
	"net/http"
)

// GatewayDo keeps relay credentials on the configured origin.
func GatewayDo(hc *http.Client, req *http.Request) (*http.Response, error) {
	client := *hc
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 && resp.StatusCode != 304 {
		resp.Body.Close()
		return nil, errors.New("拒绝网关重定向")
	}
	return resp, nil
}
