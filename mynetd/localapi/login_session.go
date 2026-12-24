package localapi

import "github.com/mynet-club/mynet_agent/shared/creds"

// LoginSession is passed only to the injected storage adapter.
type LoginSession = creds.Credential
