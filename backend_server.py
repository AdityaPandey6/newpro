"""
Real-Time NIDS Backend Server
Serves alerts via REST API and WebSocket for real-time streaming
"""

from flask import Flask, jsonify, request
from flask_cors import CORS
from flask_socketio import SocketIO, emit
from email.message import EmailMessage
import json
import os
import smtplib
from datetime import datetime
import threading
import time
from signature_engine import SignatureEngine

app = Flask(__name__)
CORS(app)
socketio = SocketIO(app, cors_allowed_origins="*")

# ========== CONFIGURATION ==========
ALERTS_FILE = "alerts.json"
ALERT_LOG_FILE = "alerts_log.txt"
UPDATE_INTERVAL = 5  # Check for new alerts every 5 seconds
DAILY_REPORT_TIME = os.getenv("DAILY_REPORT_TIME", "23:59")

# Global state tracking
last_alert_count = 0
connected_clients = set()
signature_engine = SignatureEngine()
ml_engine = None
ml_engine_error = None
last_daily_report_date = None

# ========== UTILITY FUNCTIONS ==========

def load_env_file(path=".env"):
    """Load simple KEY=value pairs from .env if present"""
    if not os.path.exists(path):
        return

    try:
        with open(path, 'r') as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue

                key, value = line.split("=", 1)
                os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))
    except Exception as e:
        print(f"Error loading {path}: {e}")

def load_alerts():
    """Load alerts from JSON file"""
    try:
        if os.path.exists(ALERTS_FILE):
            with open(ALERTS_FILE, 'r') as f:
                return json.load(f)
    except Exception as e:
        print(f"Error loading alerts: {e}")
    return []

def save_alerts(alerts):
    """Persist alerts to the JSON feed used by the UI"""
    try:
        with open(ALERTS_FILE, 'w') as f:
            json.dump(alerts, f, indent=4)
    except Exception as e:
        print(f"Error saving alerts: {e}")

def to_number(value, default=0):
    """Convert loose VM values to numbers without breaking the request"""
    try:
        if value is None or value == "":
            return default
        return float(value)
    except (TypeError, ValueError):
        return default

def normalize_vm_log(raw_log):
    """Normalize generic VM logs into the fields used by /detect"""
    if not isinstance(raw_log, dict):
        return None

    source_ip = raw_log.get("ip") or raw_log.get("source_ip") or raw_log.get("src_ip")
    source_ip = str(source_ip).strip() if source_ip else "unknown"

    return {
        "source_ip": source_ip,
        "dst_port": int(to_number(raw_log.get("dst_port"), 0)),
        "protocol": str(raw_log.get("protocol", "TCP")).upper(),
        "packet_size": to_number(raw_log.get("packet_size"), 0),
        "flow_duration": to_number(raw_log.get("flow_duration"), 0),
        "packet_rate": to_number(
            raw_log.get("packet_rate", raw_log.get("requests_per_sec")),
            0
        ),
        "flag": str(raw_log.get("flag", "SF")).upper(),
        "payload_size": to_number(raw_log.get("payload_size"), 0),
        "requests_per_sec": to_number(
            raw_log.get("requests_per_sec", raw_log.get("packet_rate")),
            0
        ),
        "anomaly_score": to_number(raw_log.get("anomaly_score"), 0),
        "timestamp": to_number(raw_log.get("timestamp"), time.time())
    }

def timestamp_to_seconds(timestamp):
    """Accept either Unix seconds or Unix milliseconds"""
    return timestamp / 1000 if timestamp > 1000000000000 else timestamp

def get_ml_engine():
    """Load the saved Random Forest model once for /detect"""
    global ml_engine, ml_engine_error

    if ml_engine or ml_engine_error:
        return ml_engine

    try:
        from ml_engine import MLEngine

        ml_engine = MLEngine()
        ml_engine.load_model()
    except Exception as e:
        ml_engine_error = str(e)
        print(f"Error loading ML model: {ml_engine_error}")
        ml_engine = None

    return ml_engine

def severity_for_type(alert_type):
    if alert_type in ("NORMAL", "Normal"):
        return "LOW"
    if alert_type in ("DDOS_FLOOD", "SYN_FLOOD", "UDP_FLOOD", "TELNET_ATTACK"):
        return "HIGH"
    return "MEDIUM"

def make_alert(alert_type, severity, source_ip, timestamp, display_time, engine):
    return {
        "type": "NORMAL" if alert_type == "Normal" else str(alert_type).upper(),
        "severity": severity,
        "source_ip": source_ip,
        "timestamp": timestamp,
        "time": display_time,
        "engine": engine
    }

def build_detection_alerts(log):
    """Apply signature rules and the saved ML model to one normalized log"""
    alerts = []
    source_ip = log["source_ip"]
    timestamp = log["timestamp"]
    display_time = datetime.fromtimestamp(timestamp_to_seconds(timestamp)).strftime("%H:%M:%S")

    signature_result = signature_engine.detect(log)
    if signature_result != "NORMAL":
        alerts.append(make_alert(
            signature_result,
            severity_for_type(signature_result),
            source_ip,
            timestamp,
            display_time,
            "Signature"
        ))

    engine = get_ml_engine()
    if engine:
        try:
            record = [
                float(log["packet_size"]),
                float(log["flow_duration"]),
                float(log["packet_rate"]),
                float(log["payload_size"]),
                log["protocol"],
                log["flag"]
            ]
            ml_result = engine.predict(record)
            if ml_result != "Normal":
                alerts.append(make_alert(
                    ml_result,
                    severity_for_type(ml_result),
                    source_ip,
                    timestamp,
                    display_time,
                    "ML"
                ))
        except Exception as e:
            print(f"ML prediction error for {source_ip}: {e}")
    else:
        anomaly_score = log["anomaly_score"]
        if anomaly_score >= 0.85:
            alerts.append(make_alert(
                "ML_ANOMALY",
                "HIGH",
                source_ip,
                timestamp,
                display_time,
                "ML"
            ))
        elif anomaly_score >= 0.65:
            alerts.append(make_alert(
                "ML_ANOMALY",
                "MEDIUM",
                source_ip,
                timestamp,
                display_time,
                "ML"
            ))

    if not alerts:
        alerts.append(make_alert("NORMAL", "LOW", source_ip, timestamp, display_time, "ML"))

    return alerts

def build_normal_event(log):
    """Create a normalized record for traffic that did not trigger an alert"""
    timestamp = log["timestamp"]
    display_time = datetime.fromtimestamp(timestamp_to_seconds(timestamp)).strftime("%H:%M:%S")

    return {
        "type": "NORMAL",
        "severity": "LOW",
        "source_ip": log["source_ip"],
        "timestamp": timestamp,
        "time": display_time,
        "engine": "System"
    }

def get_email_recipients(value):
    if not value:
        return []

    return [email.strip() for email in value.split(",") if email.strip()]

def email_enabled():
    return os.getenv("EMAIL_ENABLED", "false").lower() == "true"

def get_email_status():
    recipients = (
        get_email_recipients(os.getenv("ALERT_EMAIL_TO"))
        or get_email_recipients(os.getenv("REPORT_EMAIL_TO"))
    )

    return {
        "enabled": email_enabled(),
        "smtp_host_configured": bool(os.getenv("SMTP_HOST")),
        "smtp_username_configured": bool(os.getenv("SMTP_USERNAME")),
        "smtp_password_configured": bool(os.getenv("SMTP_PASSWORD")),
        "from_email_configured": bool(os.getenv("SMTP_FROM_EMAIL") or os.getenv("SMTP_USERNAME")),
        "recipient_configured": bool(recipients)
    }

def send_email(subject, body, recipients=None):
    """Send email using SMTP settings from environment variables"""
    if not email_enabled():
        print("[EMAIL] Skipped because EMAIL_ENABLED is not true")
        return False

    smtp_host = os.getenv("SMTP_HOST")
    smtp_port = int(os.getenv("SMTP_PORT", "587"))
    smtp_username = os.getenv("SMTP_USERNAME")
    smtp_password = os.getenv("SMTP_PASSWORD")
    smtp_from = os.getenv("SMTP_FROM_EMAIL") or smtp_username
    smtp_tls = os.getenv("SMTP_USE_TLS", "true").lower() == "true"
    final_recipients = recipients or get_email_recipients(os.getenv("ALERT_EMAIL_TO"))

    if not smtp_host or not smtp_from or not final_recipients:
        print("[EMAIL] Missing SMTP_HOST, SMTP_FROM_EMAIL/SMTP_USERNAME, or recipient email")
        return False

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = smtp_from
    message["To"] = ", ".join(final_recipients)
    message.set_content(body)

    try:
        with smtplib.SMTP(smtp_host, smtp_port, timeout=15) as server:
            if smtp_tls:
                server.starttls()

            if smtp_username and smtp_password:
                server.login(smtp_username, smtp_password)

            server.send_message(message)

        print(f"[EMAIL] Sent: {subject}")
        return True
    except Exception as e:
        print(f"[EMAIL] Send failed: {e}")
        return False

def format_alert_line(alert):
    return (
        f"- {alert.get('time', '--')} | {alert.get('severity', 'UNKNOWN')} | "
        f"{alert.get('type', 'UNKNOWN')} | {alert.get('source_ip', 'unknown')} | "
        f"{alert.get('engine', 'Unknown')}"
    )

def send_severe_attack_email(alerts):
    high_alerts = [
        alert for alert in alerts
        if str(alert.get("severity", "")).upper() == "HIGH"
        and str(alert.get("type", "")).upper() != "NORMAL"
    ]

    if not high_alerts:
        return

    subject = f"NIDS Severe Attack Alert: {len(high_alerts)} high severity event(s)"
    body = "\n".join([
        "High severity attack detected by NIDS.",
        "",
        "Events:",
        *[format_alert_line(alert) for alert in high_alerts],
        "",
        f"Generated at: {datetime.now().isoformat(timespec='seconds')}"
    ])

    send_email(subject, body, get_email_recipients(os.getenv("ALERT_EMAIL_TO")))

def build_daily_report_body(alerts):
    stats = get_alert_stats(alerts)
    attack_types = stats.get("attack_types", {})
    top_attack_lines = [
        f"- {alert_type}: {count}"
        for alert_type, count in sorted(attack_types.items(), key=lambda item: item[1], reverse=True)
        if alert_type != "NORMAL"
    ]
    recent_attack_lines = [
        format_alert_line(alert)
        for alert in alerts[-20:]
        if str(alert.get("type", "")).upper() != "NORMAL"
    ]

    return "\n".join([
        "NIDS End-of-Day Report",
        "",
        f"Generated at: {datetime.now().isoformat(timespec='seconds')}",
        "",
        "Summary:",
        f"- Total events: {stats.get('total_alerts', 0)}",
        f"- Attack events: {stats.get('attack_alerts', 0)}",
        f"- Normal events: {stats.get('normal_alerts', 0)}",
        f"- ML detections: {stats.get('ml_engine_detections', 0)}",
        f"- Signature detections: {stats.get('signature_engine_detections', 0)}",
        "",
        "Attack Types:",
        *(top_attack_lines or ["- No attacks detected"]),
        "",
        "Recent Attack Events:",
        *(recent_attack_lines or ["- No recent attack events"])
    ])

def send_daily_report():
    recipients = (
        get_email_recipients(os.getenv("REPORT_EMAIL_TO"))
        or get_email_recipients(os.getenv("ALERT_EMAIL_TO"))
    )
    subject = f"NIDS Daily Report - {datetime.now().strftime('%Y-%m-%d')}"
    body = build_daily_report_body(load_alerts())

    send_email(subject, body, recipients)

def daily_report_loop():
    """Send one daily report after DAILY_REPORT_TIME in local server time"""
    global last_daily_report_date

    while True:
        try:
            now = datetime.now()
            today = now.date().isoformat()
            current_time = now.strftime("%H:%M")
            report_time = os.getenv("DAILY_REPORT_TIME", DAILY_REPORT_TIME)

            if current_time >= report_time and last_daily_report_date != today:
                send_daily_report()
                last_daily_report_date = today
        except Exception as e:
            print(f"Error in daily report loop: {e}")

        time.sleep(60)

def get_alert_stats(alerts):
    """Calculate alert statistics"""
    total_alerts = len(alerts)
    
    # Count normal and attack alerts properly
    normal_alerts = sum(1 for a in alerts if a.get("type", "").upper() == "NORMAL")
    attack_alerts = total_alerts - normal_alerts
    
    ml_alerts = sum(1 for a in alerts if a.get("engine") == "ML")
    sig_alerts = sum(1 for a in alerts if a.get("engine") == "Signature")
    
    attack_types = {}
    for alert in alerts:
        alert_type = alert.get("type", "UNKNOWN")
        attack_types[alert_type] = attack_types.get(alert_type, 0) + 1
    
    return {
        "total_alerts": total_alerts,
        "attack_alerts": attack_alerts,
        "normal_alerts": normal_alerts,
        "ml_engine_detections": ml_alerts,
        "signature_engine_detections": sig_alerts,
        "attack_types": attack_types
    }

def check_for_new_alerts():
    """Periodically check for new alerts and broadcast to connected clients"""
    global last_alert_count
    
    while True:
        try:
            alerts = load_alerts()
            current_count = len(alerts)
            
            # If new alerts detected, notify all connected clients
            if current_count > last_alert_count:
                new_alerts = alerts[last_alert_count:]
                socketio.emit('new_alerts', {
                    'alerts': new_alerts,
                    'timestamp': datetime.now().isoformat(),
                    'total_count': current_count
                }, to=[client for client in connected_clients])
                
                print(f"[BROADCAST] {len(new_alerts)} new alert(s) sent to {len(connected_clients)} client(s)")
            
            last_alert_count = current_count
        except Exception as e:
            print(f"Error in alert check loop: {e}")
        
        time.sleep(UPDATE_INTERVAL)

# ========== REST API ENDPOINTS ==========

@app.route('/api/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({
        'status': 'healthy',
        'service': 'NIDS Backend',
        'timestamp': datetime.now().isoformat(),
        'connected_clients': len(connected_clients)
    }), 200

@app.route('/api/email/test', methods=['POST'])
def test_email():
    """Send a test email to confirm SMTP settings"""
    load_env_file()
    recipients = (
        get_email_recipients(os.getenv("ALERT_EMAIL_TO"))
        or get_email_recipients(os.getenv("REPORT_EMAIL_TO"))
    )
    sent = send_email(
        "NIDS Test Email",
        f"NIDS email configuration test sent at {datetime.now().isoformat(timespec='seconds')}.",
        recipients
    )

    return jsonify({
        "sent": sent,
        "email_status": get_email_status()
    }), 200

@app.route('/detect', methods=['POST'])
def detect_logs():
    """Accept VM logs, run simple IDS checks, and append alerts to JSON feed"""
    payload = request.get_json(silent=True) or {}
    logs = payload.get("data")

    if not isinstance(logs, list):
        return jsonify({
            "error": "Invalid payload. Expected JSON body with data as an array."
        }), 400

    alerts = []
    skipped = 0

    for raw_log in logs:
        log = normalize_vm_log(raw_log)
        if log is None:
            skipped += 1
            continue

        detection_alerts = build_detection_alerts(log)
        if detection_alerts:
            alerts.extend(detection_alerts)
        else:
            alerts.append(build_normal_event(log))

    if alerts:
        existing_alerts = load_alerts()
        existing_alerts.extend(alerts)
        save_alerts(existing_alerts)
        threading.Thread(target=send_severe_attack_email, args=(alerts,), daemon=True).start()

    return jsonify({
        "alerts": alerts,
        "skipped": skipped
    }), 200

@app.route('/api/alerts', methods=['GET'])
def get_alerts():
    """GET all alerts with optional filtering"""
    alerts = load_alerts()
    
    # Query parameters for filtering
    alert_type = request.args.get('type')
    engine = request.args.get('engine')
    limit = request.args.get('limit', type=int)
    
    # Apply filters
    if alert_type:
        alerts = [a for a in alerts if a.get('type') == alert_type]
    
    if engine:
        alerts = [a for a in alerts if a.get('engine') == engine]
    
    # Apply limit (most recent alerts)
    if limit:
        alerts = alerts[-limit:]
    
    stats = get_alert_stats(alerts)
    
    return jsonify({
        'alerts': alerts,
        'stats': stats,
        'timestamp': datetime.now().isoformat()
    }), 200

@app.route('/api/alerts/latest', methods=['GET'])
def get_latest_alerts():
    """GET the most recent alerts"""
    count = request.args.get('count', default=10, type=int)
    alerts = load_alerts()
    latest = alerts[-count:] if len(alerts) > count else alerts
    
    return jsonify({
        'alerts': latest,
        'total_count': len(alerts),
        'timestamp': datetime.now().isoformat()
    }), 200

@app.route('/api/alerts/stats', methods=['GET'])
def get_alert_statistics():
    """GET alert statistics"""
    alerts = load_alerts()
    stats = get_alert_stats(alerts)
    
    return jsonify({
        'stats': stats,
        'timestamp': datetime.now().isoformat()
    }), 200

@app.route('/api/alerts/count', methods=['GET'])
def get_alert_count():
    """GET total alert count"""
    alerts = load_alerts()
    return jsonify({
        'total_count': len(alerts),
        'attack_count': sum(1 for a in alerts if a.get("type") != "NORMAL"),
        'timestamp': datetime.now().isoformat()
    }), 200

@app.route('/api/alerts/stream', methods=['GET'])
def stream_alerts():
    """Server-Sent Events (SSE) endpoint for continuous alert streaming"""
    from flask import Response
    
    def generate():
        """Generator function for SSE streaming"""
        last_count = 0
        
        try:
            while True:
                alerts = load_alerts()
                current_count = len(alerts)
                
                if current_count > last_count:
                    new_alerts = alerts[last_count:]
                    yield f"data: {json.dumps({'new_alerts': new_alerts, 'total_count': current_count})}\n\n"
                    last_count = current_count
                
                time.sleep(1)
        except GeneratorExit:
            pass
    
    return Response(generate(), mimetype='text/event-stream')

# ========== WEBSOCKET EVENTS ==========

@socketio.on('connect')
def handle_connect():
    """Handle client connection"""
    client_id = request.sid
    connected_clients.add(client_id)
    print(f"[CONNECT] Client {client_id} connected. Total clients: {len(connected_clients)}")
    
    emit('connection_response', {
        'status': 'connected',
        'message': 'Successfully connected to NIDS server',
        'timestamp': datetime.now().isoformat()
    })
    
    # Send initial alerts to newly connected client
    alerts = load_alerts()
    emit('initial_alerts', {
        'alerts': alerts,
        'stats': get_alert_stats(alerts),
        'timestamp': datetime.now().isoformat()
    })

@socketio.on('disconnect')
def handle_disconnect():
    """Handle client disconnection"""
    client_id = request.sid
    connected_clients.discard(client_id)
    print(f"[DISCONNECT] Client {client_id} disconnected. Total clients: {len(connected_clients)}")

@socketio.on('request_alerts')
def handle_alert_request(data):
    """Handle client request for alerts"""
    alerts = load_alerts()
    emit('alert_data', {
        'alerts': alerts,
        'stats': get_alert_stats(alerts),
        'timestamp': datetime.now().isoformat()
    })

@socketio.on('request_stats')
def handle_stats_request():
    """Handle client request for statistics"""
    alerts = load_alerts()
    stats = get_alert_stats(alerts)
    emit('stats_update', {
        'stats': stats,
        'timestamp': datetime.now().isoformat()
    })

@socketio.on_error_default
def default_error_handler(e):
    """Handle WebSocket errors"""
    print(f"[ERROR] WebSocket error: {str(e)}")
    emit('error', {
        'message': 'An error occurred',
        'error': str(e)
    })

# ========== INITIALIZATION ==========

def main():
    """Start the backend server"""
    load_env_file()

    print("\n" + "="*60)
    print("NIDS Real-Time Backend Server Starting...")
    print("="*60)
    
    # Start background thread to monitor for new alerts
    alert_monitor_thread = threading.Thread(target=check_for_new_alerts, daemon=True)
    alert_monitor_thread.start()
    print("[THREAD] Alert monitoring thread started")

    daily_report_thread = threading.Thread(target=daily_report_loop, daemon=True)
    daily_report_thread.start()
    print("[THREAD] Daily email report thread started")
    
    # Start Flask + SocketIO server
    print("\n[SERVER] Starting Flask-SocketIO server on http://localhost:5000")
    print("[API] REST API endpoints available at /api/")
    print("[WS] WebSocket endpoint available at ws://localhost:5000/socket.io")
    
    socketio.run(
        app,
        host='0.0.0.0',
        port=5000,
        debug=False,
        allow_unsafe_werkzeug=True
    )

if __name__ == '__main__':
    main()
