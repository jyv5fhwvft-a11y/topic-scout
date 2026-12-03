import os
import sys
import time
import threading
import webbrowser
import urllib.request

def base_path():
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))

os.chdir(base_path())

def start_server():
    import dashboard_server
    if hasattr(dashboard_server, "main"):
        dashboard_server.main()
    elif hasattr(dashboard_server, "run"):
        dashboard_server.run()

def open_ui():
    url = "http://127.0.0.1:8080"
    for _ in range(30):
        try:
            urllib.request.urlopen(url, timeout=1)
            break
        except Exception:
            time.sleep(0.3)
    webbrowser.open(url)

if __name__ == "__main__":
    threading.Thread(target=open_ui, daemon=True).start()
    start_server()
