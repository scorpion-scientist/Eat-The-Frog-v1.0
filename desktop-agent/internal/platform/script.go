// Script materialization is separate from execution for auditing and packaging.
package platform

import "os"

// Windows supplies the embedded script; other platforms never call this helper.
func writeScriptContent(path, content string) error { return os.WriteFile(path, []byte(content), 0600) }
