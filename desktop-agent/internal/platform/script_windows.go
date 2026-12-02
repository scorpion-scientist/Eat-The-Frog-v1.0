//go:build windows

package platform

func writeScript(path string) error { return writeScriptContent(path, dnsScript) }
