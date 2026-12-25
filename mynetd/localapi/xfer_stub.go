//go:build !mynet_xfer

package localapi

// Router, rescue and ordinary Go-only builds do not advertise Xfer.
type xferService struct{}

func (*Server) registerXfer() {}
func (*xferService) close()   {}
