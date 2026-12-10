from app import create_app, socketio
import os
import socket

app = create_app()

def get_local_ip():
    """Detects the usable local IPv4 address without outbound network probes."""
    try:
        return socket.gethostbyname(socket.gethostname()) or "127.0.0.1"
    except OSError:
        return "127.0.0.1"

def ensure_port_free(port):
    """Verifies target TCP port is available cleanly without spawning external kill commands."""
    try:
        test_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        test_sock.settimeout(0.5)
        in_use = (test_sock.connect_ex(('127.0.0.1', int(port))) == 0)
        test_sock.close()
        if in_use:
            raise RuntimeError(f"Port {int(port)} is already occupied; stop the existing process or set PORT to another port.")
    except OSError as exc:
        print(f"  [!] Port check skipped: {exc}")

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    host = os.environ.get('HOST', '127.0.0.1')
    debug_enabled = os.environ.get('FLASK_DEBUG', '').strip().lower() in ('1', 'true', 'yes')
    if debug_enabled and os.environ.get('FLASK_ENV', '').lower() == 'production':
        raise RuntimeError('FLASK_DEBUG=true is forbidden when FLASK_ENV=production.')

    if os.environ.get('KILL_EXISTING_PORT', '').strip().lower() == 'true':
        ensure_port_free(port)

    ssl_cert = os.environ.get('SSL_CERT_FILE', '').strip()
    ssl_key = os.environ.get('SSL_KEY_FILE', '').strip()
    ssl_context = (ssl_cert, ssl_key) if (ssl_cert and ssl_key) else None

    lan_ip = get_local_ip()
    scheme = 'https' if ssl_context else 'http'

    print("\n" + "=" * 65)
    print("      POST-QUANTUM CRYPTOGRAPHY (PQC) PLATFORM SERVER      ")
    print("=" * 65)
    print(f"  [+] Local Access:  {scheme}://{host}:{port}")
    print(f"  [+] LAN/Wi-Fi IP:  {scheme}://{lan_ip}:{port}")
    print(f"  [+] Crypto Mode:   Triple-Hybrid PQC (ML-KEM-1024 / ML-DSA-87 / SLH-DSA)")
    print(f"  [+] Debug Mode:    {debug_enabled}")
    print("=" * 65 + "\n")

    allow_werkzeug = (
        os.environ.get('FLASK_ENV', 'development').lower() != 'production'
        or os.environ.get('ALLOW_WERKZEUG_WSGI', '').strip().lower() == 'true'
    )
    socketio.run(
        app,
        host=host,
        port=port,
        debug=debug_enabled,
        ssl_context=ssl_context,
        allow_unsafe_werkzeug=allow_werkzeug,
    )
