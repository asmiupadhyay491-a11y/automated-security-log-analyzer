"""
demo_app.py - Standalone Entry Point for Demo Login Website.

Runs independently on port 5001.
Simulates a client web application sending live authentication events
to the Automated Security Log Analyzer API on port 5000.
"""

import os
from src.demo_website import create_demo_app

if __name__ == "__main__":
    app = create_demo_app()
    port = int(os.getenv("PORT", "5001"))
    debug_mode = os.getenv("FLASK_DEBUG", "false").lower().strip() == "true"
    print("=" * 65)
    print(f"🌐 Acme Demo Login Website running at http://0.0.0.0:{port}")
    print(f"📡 Connected to Analyzer Ingestion API at {app.config['API_URL']}")
    print("=" * 65)
    app.run(host="0.0.0.0", port=port, debug=debug_mode)
