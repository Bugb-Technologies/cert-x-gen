// @id: d-go
// @name: d go
// @severity: high
package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
)

func main() {
	r, err := http.Get("http://" + os.Getenv("CERT_X_GEN_TARGET_HOST") + ":" + os.Getenv("CERT_X_GEN_TARGET_PORT") + "/debug")
	if err != nil {
		os.Exit(1)
	}
	b, _ := io.ReadAll(r.Body)
	if strings.Contains(string(b), "CXG-MARKER") {
		fmt.Println(`[{"title":"debug page","severity":"high","description":"marker"}]`)
	} else {
		fmt.Println("[]")
	}
}
