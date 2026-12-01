"""
CyberShield - Threat Detection & Security Analysis Dashboard
=============================================================
Full-stack cybersecurity application with ML-powered URL threat detection,
real-time analytics, and comprehensive security monitoring.
"""

import os
import re
from urllib.parse import urlparse
import json
import csv
import io
import sqlite3
from datetime import datetime, timedelta
import random

from dotenv import load_dotenv
# Explicitly load .env from backend application root
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(BASE_DIR, '.env'))

import numpy as np
import joblib
from flask import (
    Flask, render_template, request, redirect, url_for,
    session, flash, jsonify, Response, g
)
from werkzeug.security import generate_password_hash, check_password_hash

# Import ML module
from model.train_model import extract_features, FEATURE_NAMES, train as train_model
from services.explanation_service import explanation_engine
from services.threat_intel_service import get_threat_intelligence
from services.hibp_service import (
    check_email_breaches, get_breach_details, normalize_breach_response,
    calculate_exposure_score, generate_security_recommendations,
    extract_exposure_matrix, extract_chronological_timeline,
    get_hibp_configuration_status, verify_hibp_connection,
    validate_email_syntax, mask_email, calculate_breach_risk,
    get_test_vector_result
)

# ──────────────────────────────────────────────────────────
# APP CONFIGURATION
# ──────────────────────────────────────────────────────────

app = Flask(__name__)
app.secret_key = os.environ.get('CYBERSHIELD_SECRET_KEY', 'cybershield_secret_2026_x9k2m1')
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['SEND_FILE_MAX_AGE_DEFAULT'] = 0
app.config['DATABASE'] = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), 'cybershield.db'
)

MODEL_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'model')

# ──────────────────────────────────────────────────────────
# DATABASE
# ──────────────────────────────────────────────────────────

def get_db():
    """Get database connection for current request."""
    if 'db' not in g:
        g.db = sqlite3.connect(app.config['DATABASE'])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(error):
    """Close database at end of request."""
    db = g.pop('db', None)
    if db is not None:
        db.close()


def init_db():
    """Initialize the database schema and performance indexes."""
    db = sqlite3.connect(app.config['DATABASE'])
    db.execute("PRAGMA foreign_keys = ON")
    db.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    db.execute('''
        CREATE TABLE IF NOT EXISTS scan_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            url TEXT NOT NULL,
            prediction TEXT NOT NULL,
            risk_score REAL NOT NULL,
            confidence REAL NOT NULL,
            is_anomaly INTEGER DEFAULT 0,
            features TEXT,
            scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    ''')
    db.execute('''
        CREATE TABLE IF NOT EXISTS daily_stats (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            date TEXT NOT NULL UNIQUE,
            total_scans INTEGER DEFAULT 0,
            safe_count INTEGER DEFAULT 0,
            suspicious_count INTEGER DEFAULT 0,
            malicious_count INTEGER DEFAULT 0
        )
    ''')
    # Performance indexes for scan logs and daily statistics
    db.execute('''
        CREATE INDEX IF NOT EXISTS idx_scan_logs_user_date 
        ON scan_logs(user_id, scanned_at)
    ''')
    db.execute('''
        CREATE INDEX IF NOT EXISTS idx_scan_logs_user_pred 
        ON scan_logs(user_id, prediction)
    ''')
    db.execute('''
        CREATE INDEX IF NOT EXISTS idx_daily_stats_date 
        ON daily_stats(date)
    ''')

    # Email breach scan audit table & indexes
    db.execute('''
        CREATE TABLE IF NOT EXISTS email_breach_scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            masked_email TEXT NOT NULL,
            breach_count INTEGER DEFAULT 0,
            scan_status TEXT NOT NULL,
            risk_level TEXT DEFAULT 'clean',
            risk_score REAL DEFAULT 0,
            exposed_data_classes TEXT,
            breach_summary TEXT,
            scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        )
    ''')
    db.execute('''
        CREATE INDEX IF NOT EXISTS idx_email_breach_user_date 
        ON email_breach_scans(user_id, scanned_at)
    ''')
    db.execute('''
        CREATE INDEX IF NOT EXISTS idx_email_breach_user_status 
        ON email_breach_scans(user_id, scan_status)
    ''')

    # Graceful migration for existing scan_logs tables
    cols = [r[1] for r in db.execute('PRAGMA table_info(scan_logs)').fetchall()]
    for col in ['explanation', 'threat_intel']:
        if col not in cols:
            db.execute(f'ALTER TABLE scan_logs ADD COLUMN {col} TEXT')

    db.commit()
    db.close()


# ──────────────────────────────────────────────────────────
# ML MODEL LOADING
# ──────────────────────────────────────────────────────────

def load_models():
    """Load trained ML models."""
    models = {}
    model_path = os.path.join(MODEL_DIR, 'model.pkl')
    lr_path = os.path.join(MODEL_DIR, 'lr_model.pkl')
    iso_path = os.path.join(MODEL_DIR, 'iso_model.pkl')
    metrics_path = os.path.join(MODEL_DIR, 'metrics.json')

    if os.path.exists(model_path):
        models['rf'] = joblib.load(model_path)
    if os.path.exists(lr_path):
        models['lr'] = joblib.load(lr_path)
    if os.path.exists(iso_path):
        models['iso'] = joblib.load(iso_path)
    if os.path.exists(metrics_path):
        with open(metrics_path, 'r') as f:
            models['metrics'] = json.load(f)

    return models


# ──────────────────────────────────────────────────────────
# AUTH HELPERS
# ──────────────────────────────────────────────────────────

def login_required(f):
    """Decorator to require login."""
    from functools import wraps
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please log in to access this page.', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated


# ──────────────────────────────────────────────────────────
# ROUTES: AUTHENTICATION
# ──────────────────────────────────────────────────────────

@app.route('/signup', methods=['GET', 'POST'])
def signup():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        email = request.form.get('email', '').strip()
        password = request.form.get('password', '')
        confirm = request.form.get('confirm_password', '')

        if not username or not email or not password:
            flash('All fields are required.', 'error')
            return render_template('signup.html')

        if password != confirm:
            flash('Passwords do not match.', 'error')
            return render_template('signup.html')

        if len(password) < 6:
            flash('Password must be at least 6 characters.', 'error')
            return render_template('signup.html')

        db = get_db()
        existing = db.execute(
            'SELECT id FROM users WHERE username = ? OR email = ?',
            (username, email)
        ).fetchone()

        if existing:
            flash('Username or email already exists.', 'error')
            return render_template('signup.html')

        password_hash = generate_password_hash(password)
        db.execute(
            'INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)',
            (username, email, password_hash)
        )
        db.commit()

        flash('Account created successfully! Please log in.', 'success')
        return redirect(url_for('login'))

    return render_template('signup.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')

        db = get_db()
        user = db.execute(
            'SELECT * FROM users WHERE username = ?', (username,)
        ).fetchone()

        if user and check_password_hash(user['password_hash'], password):
            session['user_id'] = user['id']
            session['username'] = user['username']
            flash(f'Welcome back, {username}!', 'success')
            return redirect(url_for('home'))
        else:
            flash('Invalid username or password.', 'error')

    return render_template('login.html')


@app.route('/logout')
def logout():
    session.clear()
    flash('You have been logged out.', 'info')
    return redirect(url_for('login'))


# ──────────────────────────────────────────────────────────
# ROUTES: MAIN PAGES
# ──────────────────────────────────────────────────────────

@app.route('/')
@login_required
def home():
    return render_template('home.html', username=session.get('username'))


@app.route('/logs')
@login_required
def logs():
    return render_template('logs.html', username=session.get('username'))


@app.route('/analytics')
@login_required
def analytics():
    return render_template('analytics.html', username=session.get('username'))


@app.route('/about')
@login_required
def about():
    return render_template('about.html', username=session.get('username'))


@app.route('/email-breach')
@login_required
def email_breach():
    return render_template('email_breach.html', username=session.get('username'))


# ──────────────────────────────────────────────────────────
# API: SCAN URL
# ──────────────────────────────────────────────────────────

def validate_url_syntax(raw_url: str):
    """
    Validate whether the input string is a syntactically valid URL or hostname.
    Returns (is_valid: bool, normalized_url_or_error_msg: str).
    """
    if not raw_url or not isinstance(raw_url, str):
        return False, "URL is required"

    clean_url = raw_url.strip()
    if not clean_url:
        return False, "URL is required"
    if len(clean_url) < 3:
        return False, "URL is too short to be a valid web address"
    if len(clean_url) > 4096:
        return False, "URL exceeds maximum length of 4096 characters"

    # Reject whitespace
    if re.search(r"\s", clean_url):
        return False, "Invalid URL format: Web addresses cannot contain whitespace"

    # Check scheme if explicitly present
    if "://" in clean_url:
        scheme = clean_url.split("://", 1)[0].lower()
        if scheme not in ("http", "https"):
            return False, f"Invalid protocol '{scheme}://'. CyberShield only scans HTTP and HTTPS web addresses"
        target = clean_url
    else:
        target = "http://" + clean_url

    try:
        parsed = urlparse(target)
    except Exception:
        return False, "Malformed URL syntax"

    netloc = parsed.netloc or parsed.path.split('/')[0]
    if not netloc:
        return False, "Invalid URL: Missing domain or host"

    host = netloc.split(':')[0].lower()

    if host in ("localhost", "127.0.0.1"):
        return True, target

    ipv4_pattern = r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)(?::\d{1,5})?$"
    if re.match(ipv4_pattern, netloc):
        return True, target

    domain_pattern = r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}(?::\d{1,5})?$"
    if re.match(domain_pattern, netloc):
        return True, target

    return False, f"Invalid URL format: '{clean_url}' is not a valid domain or web address (e.g., https://example.com or an IP address)"


@app.route('/api/scan', methods=['POST'])
@login_required
def scan_url():
    """Scan a URL using the trained ML model with strict validation and normalization."""
    if not request.is_json:
        return jsonify({'error': 'JSON payload expected'}), 400

    data = request.get_json(silent=True)
    if not data or not isinstance(data, dict):
        return jsonify({'error': 'Invalid JSON request payload'}), 400

    raw_url = str(data.get('url', '')).strip()
    is_valid, validated_or_err = validate_url_syntax(raw_url)
    if not is_valid:
        return jsonify({'error': validated_or_err}), 400

    url = validated_or_err

    models = load_models()
    if 'rf' not in models:
        return jsonify({'error': 'Model not trained or artifacts missing. Please train the model.'}), 500

    try:
        # Extract features in exact training order
        features = extract_features(url)
        feature_vector = np.array([[features[name] for name in FEATURE_NAMES]])

        # Random Forest prediction
        rf_prediction = int(models['rf'].predict(feature_vector)[0])
        rf_proba = models['rf'].predict_proba(feature_vector)[0]
        confidence = float(max(rf_proba)) * 100

        # Isolation Forest Anomaly Detection
        is_anomaly = 0
        if 'iso' in models:
            iso_pred = models['iso'].predict(feature_vector)[0]
            is_anomaly = 1 if iso_pred == -1 else 0

        # Calibrated risk classification thresholds
        malicious_prob = float(rf_proba[1]) * 100
        if malicious_prob >= 70.0:
            prediction = 'malicious'
            risk_score = malicious_prob
        elif malicious_prob >= 35.0:
            prediction = 'suspicious'
            risk_score = malicious_prob
        else:
            prediction = 'safe'
            risk_score = malicious_prob

        # Elevate risk slightly if Isolation Forest detects structural anomaly on borderline items
        if is_anomaly and prediction == 'suspicious':
            risk_score = min(100.0, risk_score + 5.0)

        risk_score = round(min(100.0, max(0.0, risk_score)), 1)
        confidence = round(confidence, 1)

        # Generate Explainable AI (XAI) feature contributions via SHAP
        explanation = None
        try:
            explanation = explanation_engine.explain_prediction(
                models['rf'], feature_vector, FEATURE_NAMES
            )
        except Exception as xai_err:
            explanation = {
                'status': 'error',
                'method': 'Unavailable',
                'error': str(xai_err),
                'top_features': [],
                'summary_narrative': 'Local explanation generation failed.'
            }

        # Generate Threat Intelligence
        threat_intel = None
        try:
            threat_intel = get_threat_intelligence(url)
        except Exception as ti_err:
            threat_intel = {
                'status': 'unavailable',
                'provider': 'CyberShield Heuristics',
                'error': str(ti_err),
                'risk_indicators': []
            }

        # Save to database
        db = get_db()
        db.execute('''
            INSERT INTO scan_logs (user_id, url, prediction, risk_score, confidence, is_anomaly, features, explanation, threat_intel)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            session['user_id'], url, prediction, risk_score, confidence,
            is_anomaly, json.dumps(features),
            json.dumps(explanation) if explanation else None,
            json.dumps(threat_intel) if threat_intel else None
        ))

        # Update daily stats
        today = datetime.now().strftime('%Y-%m-%d')
        existing = db.execute(
            'SELECT * FROM daily_stats WHERE date = ?', (today,)
        ).fetchone()

        if existing:
            col = f'{prediction}_count'
            db.execute(f'''
                UPDATE daily_stats
                SET total_scans = total_scans + 1, {col} = {col} + 1
                WHERE date = ?
            ''', (today,))
        else:
            db.execute('''
                INSERT INTO daily_stats (date, total_scans, safe_count, suspicious_count, malicious_count)
                VALUES (?, 1, ?, ?, ?)
            ''', (today,
                  1 if prediction == 'safe' else 0,
                  1 if prediction == 'suspicious' else 0,
                  1 if prediction == 'malicious' else 0))

        db.commit()

        return jsonify({
            'url': url,
            'prediction': prediction,
            'risk_score': risk_score,
            'confidence': confidence,
            'is_anomaly': bool(is_anomaly),
            'features': features,
            'malicious_probability': round(malicious_prob, 2),
            'explanation': explanation,
            'threat_intel': threat_intel
        })

    except Exception as e:
        return jsonify({'error': f'Prediction failed: {str(e)}'}), 500


# ──────────────────────────────────────────────────────────
# API: DASHBOARD ACTIVITY
# ──────────────────────────────────────────────────────────

@app.route('/api/dashboard/activity')
@login_required
def dashboard_activity():
    """Get the 5 most recent scans for the active user."""
    db = get_db()
    logs = db.execute(
        '''SELECT id, url, prediction, risk_score, confidence, is_anomaly, scanned_at
           FROM scan_logs
           WHERE user_id = ?
           ORDER BY scanned_at DESC
           LIMIT 5''',
        (session['user_id'],)
    ).fetchall()

    return jsonify([{
        'id': log['id'],
        'url': log['url'],
        'prediction': log['prediction'],
        'risk_score': log['risk_score'],
        'confidence': log['confidence'],
        'is_anomaly': bool(log['is_anomaly']),
        'scanned_at': log['scanned_at']
    } for log in logs])


# ──────────────────────────────────────────────────────────
# API: LOGS
# ──────────────────────────────────────────────────────────

@app.route('/api/logs')
@login_required
def get_logs():
    """Get scan logs for current user with filtering, search, sorting and pagination."""
    db = get_db()

    page = max(1, request.args.get('page', 1, type=int))
    limit = max(1, min(100, request.args.get('limit', 10, type=int)))
    category = request.args.get('category', 'all').strip().lower()
    search_query = request.args.get('q', '').strip()
    sort_order = request.args.get('sort', 'desc').strip().lower()
    start_date = request.args.get('start_date', '').strip()
    end_date = request.args.get('end_date', '').strip()

    where_clauses = ['user_id = ?']
    params = [session['user_id']]

    if category in ['safe', 'suspicious', 'malicious']:
        where_clauses.append('prediction = ?')
        params.append(category)

    if search_query:
        where_clauses.append('(url LIKE ? OR prediction LIKE ?)')
        params.extend([f'%{search_query}%', f'%{search_query}%'])

    if start_date:
        where_clauses.append('DATE(scanned_at) >= ?')
        params.append(start_date)

    if end_date:
        where_clauses.append('DATE(scanned_at) <= ?')
        params.append(end_date)

    where_sql = ' AND '.join(where_clauses)
    order_sql = 'ASC' if sort_order == 'asc' else 'DESC'

    total = db.execute(f'SELECT COUNT(*) as c FROM scan_logs WHERE {where_sql}', params).fetchone()['c']

    offset = (page - 1) * limit
    logs_sql = f'''
        SELECT id, url, prediction, risk_score, confidence, is_anomaly, scanned_at
        FROM scan_logs
        WHERE {where_sql}
        ORDER BY scanned_at {order_sql}
        LIMIT ? OFFSET ?
    '''
    logs = db.execute(logs_sql, params + [limit, offset]).fetchall()
    total_pages = max(1, (total + limit - 1) // limit)

    result_items = [{
        'id': log['id'],
        'url': log['url'],
        'prediction': log['prediction'],
        'risk_score': log['risk_score'],
        'confidence': log['confidence'],
        'is_anomaly': bool(log['is_anomaly']),
        'scanned_at': log['scanned_at']
    } for log in logs]

    return jsonify({
        'logs': result_items,
        'total': total,
        'page': page,
        'pages': total_pages,
        'limit': limit
    })


@app.route('/api/logs/<int:log_id>')
@login_required
def get_log_details(log_id):
    """Get complete forensic details for a single scan log."""
    db = get_db()
    log = db.execute(
        '''SELECT id, user_id, url, prediction, risk_score, confidence, is_anomaly, features, explanation, threat_intel, scanned_at
           FROM scan_logs WHERE id = ? AND user_id = ?''',
        (log_id, session['user_id'])
    ).fetchone()

    if not log:
        return jsonify({'error': 'Scan record not found'}), 404

    features = json.loads(log['features']) if log['features'] else {}
    explanation = json.loads(log['explanation']) if log['explanation'] else None
    threat_intel = json.loads(log['threat_intel']) if log['threat_intel'] else None

    # Dynamically generate explanation if missing for legacy rows
    if not explanation and features:
        models = load_models()
        if 'rf' in models:
            try:
                feature_vector = np.array([[features[name] for name in FEATURE_NAMES]])
                explanation = explanation_engine.explain_prediction(models['rf'], feature_vector, FEATURE_NAMES)
            except Exception:
                pass

    if not threat_intel:
        try:
            threat_intel = get_threat_intelligence(log['url'])
        except Exception:
            pass

    return jsonify({
        'id': log['id'],
        'url': log['url'],
        'prediction': log['prediction'],
        'risk_score': log['risk_score'],
        'confidence': log['confidence'],
        'is_anomaly': bool(log['is_anomaly']),
        'features': features,
        'explanation': explanation,
        'threat_intel': threat_intel,
        'scanned_at': log['scanned_at']
    })


@app.route('/api/logs/<int:log_id>', methods=['DELETE'])
@login_required
def delete_log(log_id):
    """Delete a single log entry."""
    db = get_db()
    db.execute(
        'DELETE FROM scan_logs WHERE id = ? AND user_id = ?',
        (log_id, session['user_id'])
    )
    db.commit()
    return jsonify({'success': True})


@app.route('/api/logs/clear', methods=['DELETE'])
@login_required
def clear_logs():
    """Clear all logs for current user."""
    db = get_db()
    db.execute('DELETE FROM scan_logs WHERE user_id = ?', (session['user_id'],))
    db.commit()
    return jsonify({'success': True})


@app.route('/api/logs/export')
@login_required
def export_logs():
    """Export logs as CSV with formula injection protection."""
    db = get_db()
    logs = db.execute(
        '''SELECT url, prediction, risk_score, confidence, is_anomaly, scanned_at
           FROM scan_logs WHERE user_id = ? ORDER BY scanned_at DESC''',
        (session['user_id'],)
    ).fetchall()

    def sanitize_csv_cell(val):
        s = str(val) if val is not None else ''
        if s.startswith(('=', '+', '-', '@', '\t', '\r')):
            return "'" + s
        return s

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(['URL', 'Prediction', 'Risk Score', 'Confidence', 'Anomaly', 'Timestamp'])
    for log in logs:
        writer.writerow([
            sanitize_csv_cell(log['url']),
            log['prediction'],
            log['risk_score'],
            log['confidence'],
            'Yes' if log['is_anomaly'] else 'No',
            log['scanned_at']
        ])

    output.seek(0)
    return Response(
        output.getvalue(),
        mimetype='text/csv',
        headers={'Content-Disposition': 'attachment; filename=cybershield_logs.csv'}
    )


# ──────────────────────────────────────────────────────────
# API: ANALYTICS & EXTENDED METRICS
# ──────────────────────────────────────────────────────────

@app.route('/api/analytics/overview')
@login_required
def analytics_overview():
    """Get overview statistics."""
    db = get_db()

    total = db.execute(
        'SELECT COUNT(*) as c FROM scan_logs WHERE user_id = ?',
        (session['user_id'],)
    ).fetchone()['c']

    safe = db.execute(
        "SELECT COUNT(*) as c FROM scan_logs WHERE user_id = ? AND prediction = 'safe'",
        (session['user_id'],)
    ).fetchone()['c']

    suspicious = db.execute(
        "SELECT COUNT(*) as c FROM scan_logs WHERE user_id = ? AND prediction = 'suspicious'",
        (session['user_id'],)
    ).fetchone()['c']

    malicious = db.execute(
        "SELECT COUNT(*) as c FROM scan_logs WHERE user_id = ? AND prediction = 'malicious'",
        (session['user_id'],)
    ).fetchone()['c']

    anomalies = db.execute(
        'SELECT COUNT(*) as c FROM scan_logs WHERE user_id = ? AND is_anomaly = 1',
        (session['user_id'],)
    ).fetchone()['c']

    avg_risk_row = db.execute(
        'SELECT COALESCE(AVG(risk_score), 0) as avg_risk, MAX(scanned_at) as last_scan_at FROM scan_logs WHERE user_id = ?',
        (session['user_id'],)
    ).fetchone()
    avg_risk = round(float(avg_risk_row['avg_risk'] or 0), 1)
    threat_rate = round(((suspicious + malicious) / total * 100), 1) if total > 0 else 0.0

    # Email breach scan real metrics
    email_scans = db.execute(
        'SELECT COUNT(*) as c FROM email_breach_scans WHERE user_id = ?',
        (session['user_id'],)
    ).fetchone()['c']

    email_breaches = db.execute(
        "SELECT COUNT(*) as c FROM email_breach_scans WHERE user_id = ? AND scan_status = 'breached'",
        (session['user_id'],)
    ).fetchone()['c']

    email_clean = db.execute(
        "SELECT COUNT(*) as c FROM email_breach_scans WHERE user_id = ? AND scan_status = 'clean'",
        (session['user_id'],)
    ).fetchone()['c']

    return jsonify({
        'total_scans': total,
        'safe': safe,
        'suspicious': suspicious,
        'malicious': malicious,
        'anomalies': anomalies,
        'avg_risk': avg_risk,
        'threat_rate': threat_rate,
        'last_scan_at': avg_risk_row['last_scan_at'],
        'email_scans': email_scans,
        'email_breaches': email_breaches,
        'email_clean': email_clean
    })


@app.route('/api/analytics/extended')
@login_required
def analytics_extended():
    """Get extended analytics: timeframe trends, risk score histogram, top threat characteristics."""
    db = get_db()
    timeframe = request.args.get('timeframe', '30d').strip().lower()

    days_map = {'7d': 7, '30d': 30, '90d': 90}
    days = days_map.get(timeframe)

    where_clause = 'user_id = ?'
    params = [session['user_id']]

    if days:
        cutoff = (datetime.now() - timedelta(days=days)).strftime('%Y-%m-%d')
        where_clause += ' AND DATE(scanned_at) >= ?'
        params.append(cutoff)

    # 1. Threat counts in timeframe
    counts = db.execute(f'''
        SELECT 
            COALESCE(SUM(CASE WHEN prediction='safe' THEN 1 ELSE 0 END), 0) as safe,
            COALESCE(SUM(CASE WHEN prediction='suspicious' THEN 1 ELSE 0 END), 0) as suspicious,
            COALESCE(SUM(CASE WHEN prediction='malicious' THEN 1 ELSE 0 END), 0) as malicious,
            COALESCE(SUM(CASE WHEN is_anomaly=1 THEN 1 ELSE 0 END), 0) as anomalies,
            COALESCE(AVG(risk_score), 0) as avg_risk,
            COUNT(*) as total
        FROM scan_logs
        WHERE {where_clause}
    ''', params).fetchone()

    # 2. Risk Score Distribution
    risk_buckets = db.execute(f'''
        SELECT
            COALESCE(SUM(CASE WHEN risk_score <= 20 THEN 1 ELSE 0 END), 0) as b_0_20,
            COALESCE(SUM(CASE WHEN risk_score > 20 AND risk_score <= 40 THEN 1 ELSE 0 END), 0) as b_21_40,
            COALESCE(SUM(CASE WHEN risk_score > 40 AND risk_score <= 60 THEN 1 ELSE 0 END), 0) as b_41_60,
            COALESCE(SUM(CASE WHEN risk_score > 60 AND risk_score <= 80 THEN 1 ELSE 0 END), 0) as b_61_80,
            COALESCE(SUM(CASE WHEN risk_score > 80 THEN 1 ELSE 0 END), 0) as b_81_100
        FROM scan_logs
        WHERE {where_clause}
    ''', params).fetchone()

    # 3. Top Detected Threat Characteristics
    threat_logs = db.execute(f'''
        SELECT features FROM scan_logs
        WHERE {where_clause} AND prediction IN ('suspicious', 'malicious')
    ''', params).fetchall()

    char_counts = {
        'Suspicious TLD': 0,
        'Phishing Keywords': 0,
        'Raw IP Host': 0,
        'High Entropy (>4.2)': 0,
        'Multiple Hyphens (>=2)': 0,
        'Multiple Subdomains (>=2)': 0,
        'Unencrypted HTTP': 0,
        'Extended Length (>75)': 0
    }

    for row in threat_logs:
        if row['features']:
            try:
                f = json.loads(row['features'])
                if f.get('has_suspicious_tld', 0) > 0: char_counts['Suspicious TLD'] += 1
                if f.get('num_suspicious_keywords', 0) > 0: char_counts['Phishing Keywords'] += 1
                if f.get('has_ip_address', 0) > 0: char_counts['Raw IP Host'] += 1
                if f.get('url_entropy', 0) > 4.2: char_counts['High Entropy (>4.2)'] += 1
                if f.get('num_hyphens', 0) >= 2: char_counts['Multiple Hyphens (>=2)'] += 1
                if f.get('num_subdomains', 0) >= 2: char_counts['Multiple Subdomains (>=2)'] += 1
                if f.get('is_https', 0) == 0: char_counts['Unencrypted HTTP'] += 1
                if f.get('url_length', 0) > 75: char_counts['Extended Length (>75)'] += 1
            except Exception:
                pass

    top_chars = sorted(
        [{'name': k, 'count': v} for k, v in char_counts.items()],
        key=lambda x: x['count'], reverse=True
    )

    # 4. Activity trends
    activity_rows = db.execute(f'''
        SELECT DATE(scanned_at) as scan_date,
               COALESCE(SUM(CASE WHEN prediction='safe' THEN 1 ELSE 0 END), 0) as safe,
               COALESCE(SUM(CASE WHEN prediction='suspicious' THEN 1 ELSE 0 END), 0) as suspicious,
               COALESCE(SUM(CASE WHEN prediction='malicious' THEN 1 ELSE 0 END), 0) as malicious,
               COUNT(*) as total
        FROM scan_logs
        WHERE {where_clause}
        GROUP BY DATE(scanned_at)
        ORDER BY scan_date ASC
    ''', params).fetchall()

    activity = [{
        'date': r['scan_date'],
        'safe': r['safe'],
        'suspicious': r['suspicious'],
        'malicious': r['malicious'],
        'total': r['total']
    } for r in activity_rows]

    total_scans = counts['total']
    threat_scans = counts['suspicious'] + counts['malicious']
    threat_rate = round((threat_scans / total_scans * 100), 1) if total_scans > 0 else 0.0
    avg_risk = round(float(counts['avg_risk'] or 0), 1)

    return jsonify({
        'timeframe': timeframe,
        'overview': {
            'total': counts['total'],
            'safe': counts['safe'],
            'suspicious': counts['suspicious'],
            'malicious': counts['malicious'],
            'anomalies': counts['anomalies'],
            'avg_risk': avg_risk,
            'threat_rate': threat_rate
        },
        'risk_distribution': {
            '0-20': risk_buckets['b_0_20'],
            '21-40': risk_buckets['b_21_40'],
            '41-60': risk_buckets['b_41_60'],
            '61-80': risk_buckets['b_61_80'],
            '81-100': risk_buckets['b_81_100']
        },
        'top_characteristics': top_chars,
        'activity': activity
    })


@app.route('/api/threat-intel')
@login_required
def api_threat_intel():
    """Get threat intelligence indicators for a specified URL query."""
    url = request.args.get('url', '').strip()
    if not url:
        return jsonify({'error': 'URL parameter required'}), 400
    intel = get_threat_intelligence(url)
    return jsonify(intel)


@app.route('/api/analytics/daily')
@login_required
def analytics_daily():
    """Get daily scan statistics for the past 30 days in a single grouped query."""
    db = get_db()

    # Generate last 30 days list
    dates = []
    for i in range(29, -1, -1):
        d = (datetime.now() - timedelta(days=i)).strftime('%Y-%m-%d')
        dates.append(d)

    start_date = dates[0]
    rows = db.execute(
        '''SELECT DATE(scanned_at) as scan_date,
                  COALESCE(SUM(CASE WHEN prediction='safe' THEN 1 ELSE 0 END), 0) as safe,
                  COALESCE(SUM(CASE WHEN prediction='suspicious' THEN 1 ELSE 0 END), 0) as suspicious,
                  COALESCE(SUM(CASE WHEN prediction='malicious' THEN 1 ELSE 0 END), 0) as malicious,
                  COUNT(*) as total
           FROM scan_logs
           WHERE user_id = ? AND DATE(scanned_at) >= ?
           GROUP BY DATE(scanned_at)''',
        (session['user_id'], start_date)
    ).fetchall()

    data_map = {row['scan_date']: row for row in rows}
    results = []
    for d in dates:
        row = data_map.get(d)
        results.append({
            'date': d,
            'safe': row['safe'] if row else 0,
            'suspicious': row['suspicious'] if row else 0,
            'malicious': row['malicious'] if row else 0,
            'total': row['total'] if row else 0
        })

    return jsonify(results)


@app.route('/api/analytics/model')
@login_required
def analytics_model():
    """Get model performance metrics."""
    metrics_path = os.path.join(MODEL_DIR, 'metrics.json')
    if os.path.exists(metrics_path):
        with open(metrics_path, 'r') as f:
            return jsonify(json.load(f))
    return jsonify({'error': 'No metrics available'}), 404


@app.route('/api/train', methods=['POST'])
@login_required
def retrain_model():
    """Retrain the ML model."""
    try:
        metrics = train_model()
        return jsonify({'success': True, 'metrics': metrics})
    except Exception as e:
        return jsonify({'error': str(e)}), 500


# ──────────────────────────────────────────────────────────
# API: EMAIL BREACH CHECKER & SCANNER
# ──────────────────────────────────────────────────────────

@app.route('/api/email-breach/status', methods=['GET'])
@login_required
def api_email_breach_status():
    """
    Return configuration status of HIBP API key without exposing secrets.
    Checks whether HIBP_API_KEY environment variable is present and loaded.
    """
    return jsonify(get_hibp_configuration_status()), 200


@app.route('/api/email-breach/verify-connection', methods=['GET'])
@login_required
def api_email_breach_verify_connection():
    """
    Actively verify HIBP API authentication against official Have I Been Pwned API v3.
    Differentiates between missing key, invalid key, connected, rate limit, and server downtime.
    """
    return jsonify(verify_hibp_connection()), 200


@app.route('/api/email-breach/scan', methods=['POST'])
@app.route('/api/email-breach/check', methods=['POST'])
@login_required
def api_email_breach_check():
    """
    Check an email address against Have I Been Pwned API v3.
    Requires user authorization and explicit consent.
    """
    data = request.get_json(silent=True) or {}
    email = data.get('email', '').strip()
    consent = data.get('consent', False)

    if not consent:
        return jsonify({
            'error': 'User authorization and consent are required to query breach intelligence.'
        }), 400

    if not email:
        return jsonify({'error': 'Email address is required.', 'error_code': 'invalid_email'}), 400

    if not validate_email_syntax(email):
        return jsonify({
            'error': f"Invalid email address: '{email}' is not a valid email address format (e.g. user@domain.com).",
            'error_code': 'invalid_email'
        }), 400

    user_id = session['user_id']
    # Query dedicated real-time HIBP v3 service (zero fake/static 2012 historical breaches)
    result = check_email_breaches(email, user_id)

    # Rate limited
    if result.get('status') == 'rate_limited':
        return jsonify(result), 429

    # Provider or validation failure
    if result.get('status') == 'error':
        status_code = 400 if result.get('error_code') in ('invalid_email', 'provider_400') else 502
        return jsonify(result), status_code

    # Persist scan in SQLite
    db = get_db()
    cur = db.cursor()
    cur.execute('''
        INSERT INTO email_breach_scans
        (user_id, masked_email, breach_count, scan_status, risk_level, risk_score, exposed_data_classes, breach_summary)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ''', (
        user_id,
        result.get('masked_email', mask_email(email)),
        result.get('breach_count', 0),
        result.get('status', 'unknown'),
        result.get('risk_summary', {}).get('level', 'clean'),
        result.get('risk_summary', {}).get('risk_score', 0),
        json.dumps(result.get('risk_summary', {}).get('all_data_classes', [])),
        json.dumps(result.get('breaches', []))
    ))
    db.commit()
    result['scan_id'] = cur.lastrowid

    return jsonify(result), 200


@app.route('/api/email-breach/history')
@login_required
def api_email_breach_history():
    """Get paginated scan history for the current user."""
    db = get_db()
    user_id = session['user_id']
    page = max(1, request.args.get('page', 1, type=int))
    limit = min(50, max(1, request.args.get('limit', 15, type=int)))
    status_filter = request.args.get('status', 'all').strip()
    search_query = request.args.get('q', '').strip()

    where_clauses = ['user_id = ?']
    params = [user_id]

    if status_filter in ('breached', 'clean', 'api_unconfigured'):
        where_clauses.append('scan_status = ?')
        params.append(status_filter)

    if search_query:
        where_clauses.append('masked_email LIKE ?')
        params.append(f'%{search_query}%')

    where_sql = ' AND '.join(where_clauses)

    total = db.execute(f'SELECT COUNT(*) as c FROM email_breach_scans WHERE {where_sql}', params).fetchone()['c']
    offset = (page - 1) * limit

    rows = db.execute(f'''
        SELECT id, masked_email, breach_count, scan_status, risk_level, risk_score, exposed_data_classes, scanned_at
        FROM email_breach_scans
        WHERE {where_sql}
        ORDER BY scanned_at DESC
        LIMIT ? OFFSET ?
    ''', params + [limit, offset]).fetchall()

    history_items = []
    for r in rows:
        data_classes = json.loads(r['exposed_data_classes']) if r['exposed_data_classes'] else []
        history_items.append({
            'id': r['id'],
            'masked_email': r['masked_email'],
            'breach_count': r['breach_count'],
            'scan_status': r['scan_status'],
            'risk_level': r['risk_level'],
            'risk_score': r['risk_score'],
            'exposed_data_classes': data_classes,
            'scanned_at': r['scanned_at']
        })

    pages = max(1, (total + limit - 1) // limit)

    return jsonify({
        'history': history_items,
        'total': total,
        'page': page,
        'pages': pages,
        'limit': limit
    })


@app.route('/api/email-breach/details/<int:scan_id>', methods=['GET'])
@app.route('/api/email-breach/history/<int:scan_id>', methods=['GET'])
@login_required
def api_email_breach_detail(scan_id):
    """Get full details for a single email breach scan."""
    db = get_db()
    row = db.execute(
        '''SELECT id, masked_email, breach_count, scan_status, risk_level, risk_score,
                  exposed_data_classes, breach_summary, scanned_at
           FROM email_breach_scans
           WHERE id = ? AND user_id = ?''',
        (scan_id, session['user_id'])
    ).fetchone()

    if not row:
        return jsonify({'error': 'Scan record not found'}), 404

    breaches = json.loads(row['breach_summary']) if row['breach_summary'] else []
    data_classes = json.loads(row['exposed_data_classes']) if row['exposed_data_classes'] else []
    risk_summary = calculate_breach_risk(breaches)

    return jsonify({
        'id': row['id'],
        'masked_email': row['masked_email'],
        'breach_count': row['breach_count'],
        'scan_status': row['scan_status'],
        'risk_level': row['risk_level'],
        'risk_score': row['risk_score'],
        'exposed_data_classes': data_classes,
        'breaches': breaches,
        'risk_summary': risk_summary,
        'scanned_at': row['scanned_at']
    })


@app.route('/api/email-breach/history/<int:scan_id>', methods=['DELETE'])
@login_required
def api_email_breach_delete(scan_id):
    """Delete a single email breach record."""
    db = get_db()
    db.execute('DELETE FROM email_breach_scans WHERE id = ? AND user_id = ?', (scan_id, session['user_id']))
    db.commit()
    return jsonify({'success': True})


@app.route('/api/email-breach/history/clear', methods=['DELETE'])
@login_required
def api_email_breach_clear():
    """Clear all email breach scan records for the current user."""
    db = get_db()
    db.execute('DELETE FROM email_breach_scans WHERE user_id = ?', (session['user_id'],))
    db.commit()
    return jsonify({'success': True})


@app.route('/api/email-breach/test-vector', methods=['POST'])
@login_required
def api_email_breach_test_vector():
    """
    Execute an isolated test vector fixture without saving to persistent scan history.
    Fulfills Requirement 4: Clearly distinguishes testing from real live email scanning.
    """
    data = request.get_json(silent=True) or {}
    vector_type = data.get('vector_type', '').strip()
    if not vector_type:
        return jsonify({'error': 'Test vector type is required.'}), 400

    result = get_test_vector_result(vector_type)
    return jsonify(result), 200


@app.route('/api/email-breach/stats')
@login_required
def api_email_breach_stats():
    """Get aggregated email breach metrics for the active user."""
    db = get_db()
    user_id = session['user_id']
    total_scans = db.execute('SELECT COUNT(*) as c FROM email_breach_scans WHERE user_id = ?', (user_id,)).fetchone()['c']
    breached_count = db.execute("SELECT COUNT(*) as c FROM email_breach_scans WHERE user_id = ? AND scan_status = 'breached'", (user_id,)).fetchone()['c']
    clean_count = db.execute("SELECT COUNT(*) as c FROM email_breach_scans WHERE user_id = ? AND scan_status = 'clean'", (user_id,)).fetchone()['c']
    critical_count = db.execute("""
        SELECT COUNT(*) as c FROM email_breach_scans 
        WHERE user_id = ? AND (
            LOWER(risk_level) LIKE '%critical%' 
            OR LOWER(risk_level) LIKE '%high%' 
            OR risk_score >= 40
        )
    """, (user_id,)).fetchone()['c']

    return jsonify({
        'total_scans': total_scans,
        'breaches_detected': breached_count,
        'clean_emails': clean_count,
        'critical_exposures': critical_count
    })


@app.route('/api/architecture/live')
@login_required
def api_architecture_live():
    """Get live runtime telemetry, engine health, and dynamic feature weights for the Architecture view."""
    import importlib.metadata
    import platform
    from datetime import timezone
    import sklearn

    db = get_db()
    user_id = session['user_id']

    url_row = db.execute('''
        SELECT
            COUNT(*) as total_scans,
            COALESCE(SUM(CASE WHEN prediction='safe' THEN 1 ELSE 0 END), 0) as safe,
            COALESCE(SUM(CASE WHEN prediction='suspicious' THEN 1 ELSE 0 END), 0) as suspicious,
            COALESCE(SUM(CASE WHEN prediction='malicious' THEN 1 ELSE 0 END), 0) as malicious,
            COALESCE(SUM(CASE WHEN is_anomaly=1 THEN 1 ELSE 0 END), 0) as anomalies,
            COALESCE(AVG(risk_score), 0) as avg_risk,
            MAX(scanned_at) as last_scan_at
        FROM scan_logs WHERE user_id = ?
    ''', (user_id,)).fetchone()

    email_row = db.execute('''
        SELECT
            COUNT(*) as total_email_scans,
            COALESCE(SUM(CASE WHEN scan_status='breached' THEN 1 ELSE 0 END), 0) as breached
        FROM email_breach_scans WHERE user_id = ?
    ''', (user_id,)).fetchone()

    global_scans = db.execute('SELECT COUNT(*) as c FROM scan_logs').fetchone()['c']

    metrics = {}
    metrics_path = os.path.join(MODEL_DIR, 'metrics.json')
    if os.path.exists(metrics_path):
        with open(metrics_path, 'r') as f:
            metrics = json.load(f)

    hibp_status = get_hibp_configuration_status()
    try:
        import shap
        shap_version = getattr(shap, '__version__', 'installed')
    except Exception:
        shap_version = 'fallback'

    try:
        flask_version = importlib.metadata.version('flask')
    except Exception:
        flask_version = '3.x'

    return jsonify({
        'runtime': {
            'python_version': platform.python_version(),
            'flask_version': flask_version,
            'sklearn_version': sklearn.__version__,
            'shap_version': shap_version,
            'model_cache': 'Joblib + SQLite3',
            'server_utc': datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
        },
        'live_telemetry': {
            'user_scans': url_row['total_scans'],
            'safe': url_row['safe'],
            'suspicious': url_row['suspicious'],
            'malicious': url_row['malicious'],
            'anomalies': url_row['anomalies'],
            'avg_risk': round(float(url_row['avg_risk'] or 0), 1),
            'last_scan_at': url_row['last_scan_at'],
            'email_scans': email_row['total_email_scans'],
            'email_breaches': email_row['breached'],
            'global_scans': global_scans
        },
        'hibp': hibp_status,
        'model': metrics
    })


@app.context_processor
def inject_static_version():
    """Provide file-mtime cache-busting token for static CSS/JS assets."""
    css_path = os.path.join(app.static_folder or 'static', 'style.css')
    try:
        ver = int(os.path.getmtime(css_path))
    except OSError:
        ver = 1
    return {'static_version': ver}


# ──────────────────────────────────────────────────────────
# MAIN
# ──────────────────────────────────────────────────────────

if __name__ == '__main__':
    init_db()

    # Train model if not exists
    if not os.path.exists(os.path.join(MODEL_DIR, 'model.pkl')):
        print("[*] No trained model found. Training now...")
        train_model()

    app.run(debug=True, port=5000)
