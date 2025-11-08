#!/usr/bin/env python3
import os
import threading
import time
import json
from flask import Flask, render_template
from flask_socketio import SocketIO
from analyzer import stats, detect_anomalies

# Ensure correct template folder even if run from user/ dir
BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
TEMPLATES_DIR = os.path.join(BASE_DIR, 'templates')
STATIC_DIR = os.path.join(BASE_DIR, 'static')

app = Flask(__name__, template_folder=TEMPLATES_DIR, static_folder=STATIC_DIR)
socketio = SocketIO(app, cors_allowed_origins="*")

@app.route('/')
def index():
    return render_template('dashboard.html')

def push_updates():
    while True:
        time.sleep(2)
        # Prepare a serializable snapshot
        snapshot = {}
        with threading.Lock():
            # Convert keys to readable strings
            for k, v in list(stats.items()):
                key = f"{k[0]}:{k[1]}->{k[2]}:{k[3]}"
                snapshot[key] = {"count": int(v.get("count",0)), "last_seen": float(v.get("last_seen",0)), "comm": v.get("comm")}
        socketio.emit('update', json.dumps(snapshot))
        alerts = detect_anomalies()
        if alerts:
            socketio.emit('alerts', json.dumps(alerts))

if __name__ == '__main__':
    threading.Thread(target=push_updates, daemon=True).start()
    socketio.run(app, host='0.0.0.0', port=5000)
