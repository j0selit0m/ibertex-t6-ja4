// Cliente HTTPS mínimo en Go (net/http + crypto/tls) para obtener la huella JA4
// característica de la pila TLS estándar de Go.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "Uso: %s <url> [--insecure]\n", os.Args[0])
		os.Exit(1)
	}
	target := os.Args[1]
	insecure := len(os.Args) > 2 && os.Args[2] == "--insecure"

	tlsCfg := &tls.Config{InsecureSkipVerify: insecure}
	if caPath := os.Getenv("SSL_CERT_FILE"); caPath != "" && !insecure {
		if pem, err := os.ReadFile(caPath); err == nil {
			pool, _ := x509.SystemCertPool()
			if pool == nil {
				pool = x509.NewCertPool()
			}
			pool.AppendCertsFromPEM(pem)
			tlsCfg.RootCAs = pool
		}
	}

	client := &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: tlsCfg},
	}

	resp, err := client.Get(target)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error conectando a %s: %v\n", target, err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	fmt.Printf("[go-client] %s -> HTTP %d (TLS %x)\n", target, resp.StatusCode, resp.TLS.Version)
}
