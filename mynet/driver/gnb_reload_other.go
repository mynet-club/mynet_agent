//go:build (!linux || android) && (!darwin || ios)

package driver

func (d *GNBDriver) canSignalReload() bool       { return false }
func (d *GNBDriver) signalReload() (bool, error) { return false, nil }
