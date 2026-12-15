// Cliente HTTPS en Go 1.24 con soporte ECH (Encrypted Client Hello) para comparar
// un handshake TLS 1.3 convencional frente a uno con SNI interno cifrado via ECH.
package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

func main() {
	urlFlag := flag.String("url", "https://203.0.113.20/", "URL destino")
	sniFlag := flag.String("sni", "c2-ech.untrusted.local", "SNI real (interno si se usa ECH)")
	echCfgPath := flag.String("ech-config", "/usr/local/share/pki/echconfig.bin", "Ruta a ECHConfigList binario")
	noEch := flag.Bool("no-ech", false, "Desactivar ECH (envia el SNI en claro en el ClientHello)")
	flag.Parse()

	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		ServerName:         *sniFlag,
		InsecureSkipVerify: true,
		NextProtos:         []string{"h2", "http/1.1"},
	}

	if !*noEch {
		cfgBytes, err := os.ReadFile(*echCfgPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[ech-client] Error leyendo %s: %v\n", *echCfgPath, err)
			os.Exit(1)
		}
		tlsCfg.EncryptedClientHelloConfigList = cfgBytes
	}

	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:   tlsCfg,
			ForceAttemptHTTP2: true,
		},
	}

	req, err := http.NewRequest("GET", *urlFlag, nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[ech-client] Request error: %v\n", err)
		os.Exit(1)
	}
	req.Host = *sniFlag

	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[ech-client] Error conectando: %v\n", err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	echOk := resp.TLS != nil && resp.TLS.ECHAccepted
	fmt.Printf("[ech-client] status=%d ech=%v body=%s", resp.StatusCode, echOk, string(body))
}
