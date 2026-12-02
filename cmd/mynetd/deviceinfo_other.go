//go:build !darwin

package main

func readHostCPUModel() string {
	return readLinuxCPUModel()
}

func readHostMemoryTotalMB() int {
	return readLinuxMemoryTotalMB()
}
