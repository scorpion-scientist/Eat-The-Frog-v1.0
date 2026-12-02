// Shared shutdown signal lets console interrupts and Windows SCM use one path.
package platform

import (
	"os"
	"os/signal"
	"sync"
)

var shutdown = make(chan struct{})
var stopOnce sync.Once

func Stop()                 { stopOnce.Do(func() { close(shutdown) }) }
func Done() <-chan struct{} { return shutdown }
func ListenForInterrupt() {
	go func() { ch := make(chan os.Signal, 1); signal.Notify(ch, os.Interrupt); <-ch; Stop() }()
}
