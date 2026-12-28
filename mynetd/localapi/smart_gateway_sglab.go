//go:build sglab && linux

package localapi

import "net/http"

// Only the smart gateway handler is exposed by the isolated lab executable.
func (s *Server) GatewayLabHandler() http.Handler { return http.HandlerFunc(s.handleSmartGateway) }
