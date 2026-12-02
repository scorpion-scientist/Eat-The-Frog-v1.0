//go:build windows

// Windows adapter. Tokens use machine-scoped DPAPI inside an administrator/SYSTEM
// ACL directory, allowing the enrolled service identity to read them at startup.
// DNS edits are delegated to the embedded, auditable PowerShell journal adapter.
package platform

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

//go:embed dns.ps1
var dnsScript string

func replaceFile(from, to string) error {
	f, _ := windows.UTF16PtrFromString(from)
	t, _ := windows.UTF16PtrFromString(to)
	return windows.MoveFileEx(f, t, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
}

type blob struct {
	size uint32
	data *byte
}

// crypt uses documented DPAPI calls; Windows owns and releases the output blob.
func crypt(data []byte, protect bool) ([]byte, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("empty credential")
	}
	in := blob{uint32(len(data)), &data[0]}
	out := blob{}
	library := windows.NewLazySystemDLL("crypt32.dll")
	name := "CryptUnprotectData"
	flags := uintptr(1) // CRYPTPROTECT_UI_FORBIDDEN
	if protect {
		name = "CryptProtectData"
		flags |= 4
	} // CRYPTPROTECT_LOCAL_MACHINE
	ok, _, err := library.NewProc(name).Call(uintptr(unsafe.Pointer(&in)), 0, 0, 0, 0, flags, uintptr(unsafe.Pointer(&out)))
	if ok == 0 {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(uintptr(unsafe.Pointer(out.data))))
	return append([]byte(nil), unsafe.Slice(out.data, int(out.size))...), nil
}

func Protect(data []byte) ([]byte, error)   { return crypt(data, true) }
func Unprotect(data []byte) ([]byte, error) { return crypt(data, false) }

// DNS runs a fixed script with literal validated arguments; policy values never
// become executable PowerShell. The journal is written before any DNS mutation.
func DNS(action, dir string) ([]string, error) {
	switch action {
	case "capture", "apply", "restore", "check", "recover":
	default:
		return nil, fmt.Errorf("invalid DNS action")
	}
	mutexName, _ := windows.UTF16PtrFromString("Global\\EatTheFrogDNSJournal")
	mutex, err := windows.CreateMutex(nil, false, mutexName)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(mutex)
	result, err := windows.WaitForSingleObject(mutex, 10000)
	if err != nil {
		return nil, err
	}
	if result != windows.WAIT_OBJECT_0 && result != windows.WAIT_ABANDONED {
		return nil, fmt.Errorf("DNS journal lock unavailable")
	}
	defer windows.ReleaseMutex(mutex)
	scriptPath := filepath.Join(dir, "dns-adapter.ps1")
	if err := writeScript(scriptPath); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", scriptPath, "-Action", action, "-StateDirectory", dir)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	output, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("DNS %s failed: %s", action, output)
	}
	if action == "capture" {
		var upstreams []string
		err = json.Unmarshal(output, &upstreams)
		return upstreams, err
	}
	return nil, nil
}

type serviceHandler struct{ run func() error }

func (h serviceHandler) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	done := make(chan error, 1)
	go func() { done <- h.run() }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-done:
			if err != nil {
				return true, 1
			}
			return false, 0
		case request := <-requests:
			switch request.Cmd {
			case svc.Interrogate:
				status <- request.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				Stop()
				<-done
				return false, 0
			}
		}
	}
}

// RunService integrates SCM stop/shutdown with the same cleanup as console mode.
func RunService(name string, run func() error) error {
	isService, err := svc.IsWindowsService()
	if err != nil {
		return err
	}
	if isService {
		return svc.Run(name, serviceHandler{run})
	}
	return run()
}
