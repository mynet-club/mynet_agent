package localapi

import (
	"context"
	"net/http"
	"strconv"

	"github.com/mynet-club/mynet_agent/mynet/utc/provision"
)

// UTCClient binds the shared provisioning contract to the current relay session.
// Notifications carry no credentials, endpoints or policy.
func (s *Server) UTCClient(ctx context.Context, node string, active func() bool) (provision.Client, bool) {
	id, err := strconv.ParseUint(node, 10, 64)
	cred, _ := s.mcpRequireCredential()
	if err != nil || id == 0 || cred == nil || cred.UserID == "" || cred.TenantID == "" || !active() {
		return provision.Client{}, false
	}
	return provision.Client{Context: ctx, Node: node, Current: func() bool {
		current, _ := s.mcpRequireCredential()
		return ctx.Err() == nil && active() && current != nil && current.UserID == cred.UserID && current.TenantID == cred.TenantID
	}, Call: func(method, path string, body any) ([]byte, int, error) {
		read := method == http.MethodGet && (path == "/api/v1/utc/client-config?node_id="+node || path == "/api/v1/utc/acceleration")
		fields, _ := body.(map[string]string)
		renew := method == http.MethodPost && path == "/api/v1/utc/client-enroll" && len(fields) == 2 && fields["node_id"] == node && fields["csr_pem"] != ""
		if !read && !renew {
			return nil, 403, provision.ErrAccount
		}
		return s.mcpCloudCall(ctx, cred, method, path, body)
	}}, true
}
