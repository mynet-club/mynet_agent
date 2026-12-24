package main

import (
	"github.com/mynet-club/mynet_agent/mynet/utc/enrollment"
	"github.com/mynet-club/mynet_agent/mynetd/localapi"
	"github.com/mynet-club/mynet_agent/shared/utils"
	"path/filepath"
)

func utcDirPath() string { return filepath.Dir(utcRefsPath()) }

func (m *utcManager) GenerateEnrollCSR(nodeID string) (string, error) {
	m.bundleMu.Lock()
	defer m.bundleMu.Unlock()
	return enrollment.GenerateEnrollCSR(utcDirPath(), nodeID)
}
func (m *utcManager) InstallEnrollBundle(req localapi.UTCEnrollInstallRequest) (localapi.UTCLocalStatus, error) {
	m.bundleMu.Lock()
	defer m.bundleMu.Unlock()
	err := enrollment.InstallEnrollBundle(utcRefsPath(), filepath.Join(utils.GetMyNetHome(), "state", "utc"), req)
	return m.Status(), err
}
