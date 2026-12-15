"""Local launcher for the Compliance Auditor Dashboard (binds 127.0.0.1:8000)."""

import os
from dashboard.app import create_app

app = create_app()

if __name__ == "__main__":
    host = os.getenv("DASHBOARD_HOST", "127.0.0.1")
    port = int(os.getenv("DASHBOARD_PORT", "8000"))
    debug = os.getenv("FLASK_DEBUG", "false").lower() == "true"
    print(f"[Compliance Auditor] Dashboard aktif di http://{host}:{port}")
    app.run(host=host, port=port, debug=debug)
