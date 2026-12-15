#!/usr/bin/env python3
"""Cliente HTTPS con perfiles TLS configurables para pruebas de huella JA4.

Permite generar conexiones TLS reproducibles con:
  - Perfil estándar (TLS 1.3 por defecto del sistema)
  - Perfil personalizado TLS 1.2 con conjunto reducido de cipher suites
    (útil para contrastar cómo cambia la huella JA4 y probar correlación JA4+JA4X)
"""
import argparse
import ssl
import urllib.request


def main():
    parser = argparse.ArgumentParser(description="Cliente de pruebas de perfil TLS / JA4")
    parser.add_argument("url", help="URL HTTPS de destino")
    parser.add_argument(
        "--profile",
        choices=["default", "tls12-reduced", "tls12-alt"],
        default="default",
        help="Perfil TLS a negociar",
    )
    parser.add_argument("--insecure", action="store_true", help="No verificar certificado del servidor")
    args = parser.parse_args()

    ctx = ssl.create_default_context()
    if args.insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    if args.profile == "tls12-reduced":
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_ciphers("ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384")
    elif args.profile == "tls12-alt":
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_ciphers("ECDHE-RSA-CHACHA20-POLY1305:ECDHE-RSA-AES256-GCM-SHA384:AES256-GCM-SHA384")

    req = urllib.request.Request(args.url, headers={"User-Agent": f"IbertexTLSProbe/{args.profile}"})
    with urllib.request.urlopen(req, context=ctx, timeout=10) as resp:
        body = resp.read()
        print(f"[tls_profile_client:{args.profile}] {args.url} -> HTTP {resp.status} ({len(body)} B)")


if __name__ == "__main__":
    main()
