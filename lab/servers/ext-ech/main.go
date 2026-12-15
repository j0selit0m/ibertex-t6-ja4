// Servidor TLS 1.3 con soporte real de Encrypted Client Hello (ECH, RFC 9849)
// para estudiar en laboratorio como ECH oculta el SNI interno tras un public_name.
package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
)

func buildECHConfig(configID uint8, pubKey []byte, publicName string) ([]byte, []byte) {
	var contents bytes.Buffer
	// HpkeKeyConfig: config_id(1) + kem_id(2: 0x0020 X25519) + pubkey_len(2) + pubkey + suites_len(2) + suites
	contents.WriteByte(configID)
	binary.Write(&contents, binary.BigEndian, uint16(0x0020)) // DHKEM(X25519, HKDF-SHA256)
	binary.Write(&contents, binary.BigEndian, uint16(len(pubKey)))
	contents.Write(pubKey)
	binary.Write(&contents, binary.BigEndian, uint16(4))      // 1 cipher suite = 4 bytes
	binary.Write(&contents, binary.BigEndian, uint16(0x0001)) // HKDF-SHA256
	binary.Write(&contents, binary.BigEndian, uint16(0x0001)) // AES-128-GCM

	contents.WriteByte(64) // maximum_name_length
	contents.WriteByte(byte(len(publicName)))
	contents.WriteString(publicName)
	binary.Write(&contents, binary.BigEndian, uint16(0)) // extensions len = 0

	var cfg bytes.Buffer
	binary.Write(&cfg, binary.BigEndian, uint16(0xfe0d)) // ECH version draft-13 / RFC 9849
	binary.Write(&cfg, binary.BigEndian, uint16(contents.Len()))
	cfg.Write(contents.Bytes())

	var list bytes.Buffer
	binary.Write(&list, binary.BigEndian, uint16(cfg.Len()))
	list.Write(cfg.Bytes())

	return cfg.Bytes(), list.Bytes()
}

func main() {
	certPath := os.Getenv("CERT_FILE")
	if certPath == "" {
		certPath = "/certs/server.crt"
	}
	keyPath := os.Getenv("KEY_FILE")
	if keyPath == "" {
		keyPath = "/certs/server.key"
	}
	echOutPath := os.Getenv("ECH_CONFIG_OUT")
	if echOutPath == "" {
		echOutPath = "/pki/echconfig.bin"
	}
	publicName := os.Getenv("ECH_PUBLIC_NAME")
	if publicName == "" {
		publicName = "cover.iber-cdn.local"
	}

	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		log.Fatalf("[ext-ech] Error cargando certificado: %v", err)
	}

	privKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		log.Fatalf("[ext-ech] Error generando clave X25519 ECH: %v", err)
	}

	rawCfg, cfgList := buildECHConfig(1, privKey.PublicKey().Bytes(), publicName)
	if err := os.WriteFile(echOutPath, cfgList, 0644); err != nil {
		log.Fatalf("[ext-ech] Error escribiendo %s: %v", echOutPath, err)
	}
	log.Printf("[ext-ech] ECHConfigList (%d B) generado para public_name=%s en %s", len(cfgList), publicName, echOutPath)

	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
		EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{
			{
				Config:      rawCfg,
				PrivateKey:  privKey.Bytes(),
				SendAsRetry: true,
			},
		},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		echAccepted := false
		sni := ""
		if r.TLS != nil {
			echAccepted = r.TLS.ECHAccepted
			sni = r.TLS.ServerName
		}
		log.Printf("[ext-ech] HTTP %s %s | SNI=%q | ECHAccepted=%v", r.Method, r.URL.Path, sni, echAccepted)
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprintf(w, "ext-ech OK | inner_sni=%s | ech_accepted=%v\n", sni, echAccepted)
	})

	ln, err := net.Listen("tcp", ":443")
	if err != nil {
		log.Fatalf("[ext-ech] Error escuchando en :443: %v", err)
	}
	srv := &http.Server{Handler: mux, TLSConfig: tlsCfg}
	log.Println("[ext-ech] Escuchando TLS 1.3 + ECH en 203.0.113.20:443")
	log.Fatal(srv.ServeTLS(ln, "", ""))
}
