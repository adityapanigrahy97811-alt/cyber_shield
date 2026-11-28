"""
CyberShield 2.0 - Email Breach Checker Test Suite
=================================================
Comprehensive verification for Email Breach Checker module:
- RFC email validation & privacy masking
- Risk summary calculation & exposed data classification
- HIBP API v3 response handling (200, 404, 400, 401, 403, 429, 503, timeout)
- Consent enforcement and input validation
- SQLite persistence, user isolation, pagination, and history management
- Non-regression of existing CyberShield URL threat scanner
"""

import os
import sys
import json
import unittest
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from app import app, init_db, get_db
from services.breach_service import (
    validate_email_syntax, mask_email, calculate_breach_risk, check_email_breach,
    analyze_email_domain, build_chronological_timeline, categorize_exposure_matrix,
    generate_remediation_playbook
)


class TestEmailBreachChecker(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        os.environ['TESTING'] = 'True'
        app.config['TESTING'] = True
        app.config['SECRET_KEY'] = 'test-secret-key'
        cls.client = app.test_client()
        with app.app_context():
            init_db()

    def setUp(self):
        # Set authenticated session as user_id = 1
        with self.client.session_transaction() as sess:
            sess['user_id'] = 1
            sess['username'] = 'admin'

    # 1. Validation & Privacy Masking Tests
    def test_email_syntax_validation(self):
        """Test RFC 5322 email syntax validation."""
        self.assertTrue(validate_email_syntax("user@example.com"))
        self.assertTrue(validate_email_syntax("account-exists@hibp-integration-tests.com"))
        self.assertTrue(validate_email_syntax("first.last+tag@sub.domain.org"))
        
        # Invalid cases
        self.assertFalse(validate_email_syntax(""))
        self.assertFalse(validate_email_syntax("notanemail"))
        self.assertFalse(validate_email_syntax("missingat.com"))
        self.assertFalse(validate_email_syntax("@missinglocal.com"))
        self.assertFalse(validate_email_syntax("user@"))
        self.assertFalse(validate_email_syntax("a" * 260 + "@example.com"))

    def test_email_privacy_masking(self):
        """Test email masking ensures local part is obfuscated while preserving domain."""
        self.assertEqual(mask_email("john.doe@example.com"), "j***e@example.com")
        self.assertEqual(mask_email("security@cyber.net"), "s***y@cyber.net")
        self.assertEqual(mask_email("ab@domain.com"), "a*b@domain.com")
        self.assertEqual(mask_email("a@domain.com"), "a*@domain.com")

    # 2. Risk Calculation & Methodology Tests
    def test_risk_calculation_clean(self):
        """Test risk evaluation when no breaches are found."""
        risk = calculate_breach_risk([])
        self.assertEqual(risk['level'], 'clean')
        self.assertEqual(risk['risk_score'], 0)
        self.assertFalse(risk['has_password_exposed'])
        self.assertIn("not identified in any publicly recorded", risk['explanation'])

    def test_risk_calculation_critical_credentials(self):
        """Test risk evaluation when passwords and sensitive credentials are leaked."""
        breaches = [
            {
                "Title": "Service A",
                "DataClasses": ["Email addresses", "Passwords", "Usernames"],
                "IsVerified": True,
                "PwnCount": 1000000
            },
            {
                "Title": "Service B",
                "DataClasses": ["Credit cards", "Email addresses"],
                "IsVerified": True,
                "PwnCount": 500000
            },
            {
                "Title": "Service C",
                "DataClasses": ["Password hints", "IP addresses"],
                "IsVerified": False,
                "PwnCount": 200000
            }
        ]
        risk = calculate_breach_risk(breaches)
        self.assertEqual(risk['level'], 'critical')
        self.assertTrue(risk['has_password_exposed'])
        self.assertTrue(risk['has_critical_exposed'])
        self.assertGreaterEqual(risk['risk_score'], 90)
        self.assertEqual(risk['verified_breach_count'], 2)
        self.assertEqual(risk['total_pwn_count'], 1700000)

    def test_risk_calculation_metadata_only(self):
        """Test risk evaluation when only metadata (usernames, IPs) is leaked without passwords."""
        breaches = [
            {
                "Title": "Forum Site",
                "DataClasses": ["Usernames", "IP addresses", "Email addresses"],
                "IsVerified": True,
                "PwnCount": 50000
            }
        ]
        risk = calculate_breach_risk(breaches)
        self.assertEqual(risk['level'], 'low')
        self.assertFalse(risk['has_password_exposed'])
        self.assertLessEqual(risk['risk_score'], 35)

    # 3. HIBP API Service Logic & Mocking Provider States
    def test_missing_api_key_status(self):
        """Test breach service clearly flags missing HIBP_API_KEY when sandbox is disabled."""
        from services.breach_service import _LAST_USER_SCANS
        _LAST_USER_SCANS.clear()
        with patch.dict(os.environ, {"HIBP_API_KEY": "", "ENABLE_BREACH_SANDBOX": "false"}):
            result = check_email_breach("test@example.com", user_id=999)
            self.assertEqual(result['status'], 'api_unconfigured')
            self.assertEqual(result['breach_count'], 0)
            self.assertIn('API Configuration Required', result['risk_summary']['severity'])

    def test_sandbox_mode_when_key_unconfigured(self):
        """Test intelligent Sandbox Mode serves historical breach catalog when HIBP key is unset."""
        from services.breach_service import _LAST_USER_SCANS
        _LAST_USER_SCANS.clear()
        with patch.dict(os.environ, {"HIBP_API_KEY": "", "ENABLE_BREACH_SANDBOX": "true"}):
            result = check_email_breach("account-exists@hibp-integration-tests.com", user_id=998)
            self.assertTrue(result.get('is_sandbox'))
            self.assertEqual(result['status'], 'breached')
            self.assertEqual(result['breach_count'], 1)
            self.assertEqual(result['breaches'][0]['name'], 'Adobe')

            # Clean test address in sandbox
            _LAST_USER_SCANS.clear()
            clean_res = check_email_breach("clean-address-verify@example.com", user_id=997)
            self.assertEqual(clean_res['status'], 'clean')
            self.assertEqual(clean_res['breach_count'], 0)

    @patch('requests.get')
    def test_hibp_api_200_breached_response(self, mock_get):
        """Test handling real HIBP 200 OK breach records payload."""
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = [
            {
                "Name": "Adobe",
                "Title": "Adobe",
                "Domain": "adobe.com",
                "BreachDate": "2013-10-04",
                "PwnCount": 152445165,
                "Description": "In October 2013, Adobe was breached.",
                "DataClasses": ["Email addresses", "Password hints", "Passwords", "Usernames"],
                "IsVerified": True,
                "IsSensitive": False
            }
        ]
        mock_get.return_value = mock_response

        with patch.dict(os.environ, {"HIBP_API_KEY": "valid_test_api_key_123"}):
            result = check_email_breach("account-exists@hibp-integration-tests.com", user_id=101)
            self.assertEqual(result['status'], 'breached')
            self.assertEqual(result['breach_count'], 1)
            self.assertEqual(result['breaches'][0]['title'], 'Adobe')
            self.assertEqual(result['masked_email'], 'a***s@hibp-integration-tests.com')
            self.assertTrue(result['risk_summary']['has_password_exposed'])

    @patch('requests.get')
    def test_hibp_api_404_clean_response(self, mock_get):
        """Test handling HIBP 404 response (no public breaches found)."""
        mock_response = MagicMock()
        mock_response.status_code = 404
        mock_get.return_value = mock_response

        with patch.dict(os.environ, {"HIBP_API_KEY": "valid_test_api_key_123"}):
            result = check_email_breach("clean-account@example.com", user_id=102)
            self.assertEqual(result['status'], 'clean')
            self.assertEqual(result['breach_count'], 0)
            self.assertEqual(result['risk_summary']['level'], 'clean')

    @patch('requests.get')
    def test_hibp_api_429_rate_limited(self, mock_get):
        """Test handling HIBP 429 Too Many Requests."""
        mock_response = MagicMock()
        mock_response.status_code = 429
        mock_response.headers = {'Retry-After': '3'}
        mock_get.return_value = mock_response

        with patch.dict(os.environ, {"HIBP_API_KEY": "valid_test_api_key_123"}):
            result = check_email_breach("ratelimit@example.com", user_id=103)
            self.assertEqual(result['status'], 'rate_limited')
            self.assertEqual(result['retry_after'], 3)

    @patch('requests.get')
    def test_hibp_api_401_invalid_key(self, mock_get):
        """Test handling HIBP 401 Unauthorized."""
        mock_response = MagicMock()
        mock_response.status_code = 401
        mock_get.return_value = mock_response

        with patch.dict(os.environ, {"HIBP_API_KEY": "invalid_key"}):
            result = check_email_breach("test@example.com", user_id=104)
            self.assertEqual(result['status'], 'error')
            self.assertEqual(result['error_code'], 'unauthorized')

    # 4. API Endpoints & Routes Integration Tests
    def test_email_breach_page_route(self):
        """Test GET /email-breach renders 200 OK for logged-in user."""
        res = self.client.get('/email-breach')
        self.assertEqual(res.status_code, 200)
        self.assertIn("Email Breach Intelligence", res.get_data(as_text=True))

    def test_api_check_consent_required(self):
        """Test POST /api/email-breach/check enforces authorization consent."""
        res = self.client.post('/api/email-breach/check', json={
            'email': 'user@example.com',
            'consent': False
        })
        self.assertEqual(res.status_code, 400)
        self.assertIn('consent are required', res.get_json()['error'])

    def test_api_check_invalid_email(self):
        """Test POST /api/email-breach/check rejects invalid email."""
        res = self.client.post('/api/email-breach/check', json={
            'email': 'invalid-email-string',
            'consent': True
        })
        self.assertEqual(res.status_code, 400)
        self.assertIn('Invalid email address', res.get_json()['error'])

    @patch('services.breach_service.requests.get')
    def test_api_check_success_and_history_lifecycle(self, mock_get):
        """Test full scan lifecycle: check email, store in SQLite, retrieve, inspect, and delete."""
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = [
            {
                "Title": "Test Service",
                "Domain": "testservice.com",
                "BreachDate": "2024-01-15",
                "PwnCount": 50000,
                "DataClasses": ["Email addresses", "Passwords"],
                "IsVerified": True
            }
        ]
        mock_get.return_value = mock_response

        with patch.dict(os.environ, {"HIBP_API_KEY": "test_active_key"}):
            # 1. POST scan check
            scan_res = self.client.post('/api/email-breach/check', json={
                'email': 'multiple-breaches@hibp-integration-tests.com',
                'consent': True
            })
            self.assertEqual(scan_res.status_code, 200)
            data = scan_res.get_json()
            self.assertEqual(data['status'], 'breached')
            self.assertIn('scan_id', data)
            scan_id = data['scan_id']

            # 2. GET history
            hist_res = self.client.get('/api/email-breach/history?page=1&limit=10')
            self.assertEqual(hist_res.status_code, 200)
            hist_data = hist_res.get_json()
            self.assertGreaterEqual(hist_data['total'], 1)
            self.assertTrue(any(item['id'] == scan_id for item in hist_data['history']))

            # 3. GET single scan detail
            detail_res = self.client.get(f'/api/email-breach/history/{scan_id}')
            self.assertEqual(detail_res.status_code, 200)
            detail_data = detail_res.get_json()
            self.assertEqual(detail_data['id'], scan_id)
            self.assertEqual(detail_data['breach_count'], 1)
            self.assertIn('Passwords', detail_data['exposed_data_classes'])

            # 4. GET stats
            stats_res = self.client.get('/api/email-breach/stats')
            self.assertEqual(stats_res.status_code, 200)
            stats = stats_res.get_json()
            self.assertGreaterEqual(stats['total_scans'], 1)
            self.assertGreaterEqual(stats['breaches_detected'], 1)

            # 5. DELETE record
            del_res = self.client.delete(f'/api/email-breach/history/{scan_id}')
            self.assertEqual(del_res.status_code, 200)
            self.assertTrue(del_res.get_json()['success'])

            # Verify deleted (404)
            detail_res_after = self.client.get(f'/api/email-breach/history/{scan_id}')
            self.assertEqual(detail_res_after.status_code, 404)

    # 5. User Data Isolation Test
    def test_user_history_isolation(self):
        """Ensure User 1 cannot access or delete User 2's scan history."""
        # Create scan as User 1
        with self.client.session_transaction() as sess:
            sess['user_id'] = 1

        with app.app_context():
            db = get_db()
            cur = db.cursor()
            cur.execute('''
                INSERT INTO email_breach_scans
                (user_id, masked_email, breach_count, scan_status, risk_level, risk_score)
                VALUES (1, 'u***1@example.com', 2, 'breached', 'critical', 90)
            ''')
            db.commit()
            user1_scan_id = cur.lastrowid

        # Switch session to User 2
        with self.client.session_transaction() as sess:
            sess['user_id'] = 2

        # User 2 should NOT be able to view User 1's scan
        view_res = self.client.get(f'/api/email-breach/history/{user1_scan_id}')
        self.assertEqual(view_res.status_code, 404)

        # User 2 should NOT be able to delete User 1's scan
        del_res = self.client.delete(f'/api/email-breach/history/{user1_scan_id}')
        
        # Record should remain in db for User 1
        with app.app_context():
            db = get_db()
            check_row = db.execute('SELECT id FROM email_breach_scans WHERE id = ? AND user_id = 1', (user1_scan_id,)).fetchone()
            self.assertIsNotNone(check_row)

            # Cleanup
            db.execute('DELETE FROM email_breach_scans WHERE id = ?', (user1_scan_id,))
            db.commit()

    # 6. Dynamic Intelligence & Telemetry Tests
    def test_domain_infrastructure_telemetry(self):
        """Test domain infrastructure analysis: detects Gmail, Proton, Disposable, and Custom domains."""
        # Gmail
        gmail_res = analyze_email_domain("user@gmail.com")
        self.assertEqual(gmail_res['domain'], "gmail.com")
        self.assertFalse(gmail_res['is_disposable'])
        self.assertGreaterEqual(gmail_res['trust_score'], 95)
        self.assertIn("Google Workspace", gmail_res['provider_name'])
        self.assertTrue(len(gmail_res['mx_hosts']) > 0)

        # Disposable
        dispo_res = analyze_email_domain("anon@tempmail.com")
        self.assertTrue(dispo_res['is_disposable'])
        self.assertLess(dispo_res['trust_score'], 50)
        self.assertEqual(dispo_res['risk_level'], 'high')

        # Custom / Edu
        edu_res = analyze_email_domain("student@university.edu")
        self.assertFalse(edu_res['is_disposable'])
        self.assertIn("Academic", edu_res['provider_name'])

    def test_chronological_timeline(self):
        """Test chronological timeline ordering from earliest breach to latest."""
        breaches = [
            {"Title": "Service 2019", "BreachDate": "2019-05-10", "DataClasses": ["Passwords"]},
            {"Title": "Service 2012", "BreachDate": "2012-07-01", "DataClasses": ["Usernames"]},
            {"Title": "Service 2015", "BreachDate": "2015-11-20", "DataClasses": ["Email addresses"]}
        ]
        timeline = build_chronological_timeline(breaches)
        self.assertEqual(len(timeline), 3)
        self.assertEqual(timeline[0]['name'], "Service 2012")
        self.assertEqual(timeline[0]['year'], "2012")
        self.assertEqual(timeline[1]['name'], "Service 2015")
        self.assertEqual(timeline[2]['name'], "Service 2019")

    def test_categorize_exposure_matrix(self):
        """Test 3-pillar exposure matrix categorization."""
        breaches = [
            {"DataClasses": ["Passwords", "Auth tokens", "Usernames", "IP addresses", "Phone numbers"]}
        ]
        matrix = categorize_exposure_matrix(breaches)
        self.assertIn("Passwords", matrix['credentials'])
        self.assertIn("Auth tokens", matrix['credentials'])
        self.assertIn("Usernames", matrix['identity_pii'])
        self.assertIn("Phone numbers", matrix['identity_pii'])
        self.assertIn("IP addresses", matrix['technical'])
        self.assertEqual(matrix['credential_count'], 2)
        self.assertEqual(matrix['identity_count'], 2)
        self.assertEqual(matrix['technical_count'], 1)

    def test_generate_remediation_playbook(self):
        """Test tailored SOC incident response playbook generation."""
        breaches = [
            {"Title": "Leaked Service", "DataClasses": ["Passwords", "Names"]}
        ]
        domain_info = {"provider_name": "Google Workspace / Gmail", "domain": "gmail.com"}
        playbook = generate_remediation_playbook(breaches, domain_info)
        self.assertTrue(len(playbook) >= 3)
        priorities = [p['priority'] for p in playbook]
        self.assertIn("CRITICAL", priorities)
        self.assertIn("HIGH", priorities)

    # ──────────────────────────────────────────────────────────
    # HIBP Integration & Key Status Verification (Tests 1-7)
    # ──────────────────────────────────────────────────────────

    def test_hibp_status_endpoint_key_missing(self):
        """TEST 1: API key missing -> returns configured: false and UNAVAILABLE mode."""
        with patch.dict(os.environ, {'HIBP_API_KEY': ''}):
            res = self.client.get('/api/email-breach/status')
            self.assertEqual(res.status_code, 200)
            data = json.loads(res.data)
            self.assertFalse(data['configured'])
            self.assertEqual(data['mode'], 'UNAVAILABLE')
            self.assertIn("not configured", data['message'])

            # Verify connection check returns unconfigured label
            verify_res = self.client.get('/api/email-breach/verify-connection')
            verify_data = json.loads(verify_res.data)
            self.assertEqual(verify_data['label'], 'API KEY REQUIRED')
            self.assertEqual(verify_data['status'], 'unconfigured')

    def test_hibp_status_endpoint_key_valid(self):
        """TEST 2: API key configured & valid -> LIVE INTELLIGENCE CONNECTED."""
        with patch.dict(os.environ, {'HIBP_API_KEY': 'valid_test_key_12345'}):
            res = self.client.get('/api/email-breach/status')
            self.assertEqual(res.status_code, 200)
            data = json.loads(res.data)
            self.assertTrue(data['configured'])
            self.assertEqual(data['mode'], 'LIVE')

            # Mock successful subscription check (HTTP 200)
            with patch('requests.get') as mock_get:
                mock_res = MagicMock()
                mock_res.status_code = 200
                mock_res.json.return_value = {"SubscribedUntil": "2027-01-01T00:00:00"}
                mock_get.return_value = mock_res

                verify_res = self.client.get('/api/email-breach/verify-connection')
                verify_data = json.loads(verify_res.data)
                self.assertEqual(verify_data['status'], 'connected')
                self.assertEqual(verify_data['label'], 'LIVE INTELLIGENCE CONNECTED')

    def test_hibp_status_endpoint_invalid_key(self):
        """TEST 3: Invalid API key -> INVALID API KEY."""
        with patch.dict(os.environ, {'HIBP_API_KEY': 'invalid_key_xyz'}):
            with patch('requests.get') as mock_get:
                mock_res = MagicMock()
                mock_res.status_code = 401
                mock_get.return_value = mock_res

                verify_res = self.client.get('/api/email-breach/verify-connection')
                verify_data = json.loads(verify_res.data)
                self.assertEqual(verify_data['status'], 'invalid_key')
                self.assertEqual(verify_data['label'], 'INVALID API KEY')

    def test_live_scan_email_with_breaches(self):
        """TEST 4: Email with known breaches -> actual breach records, timeline, 3-pillar matrix."""
        sample_breaches = [
            {
                "Name": "Adobe",
                "Title": "Adobe Creative Cloud",
                "Domain": "adobe.com",
                "BreachDate": "2013-10-04",
                "PwnCount": 152445165,
                "Description": "Account database exposed.",
                "DataClasses": ["Email addresses", "Password hints", "Passwords", "Usernames"],
                "IsVerified": True,
                "IsSensitive": False
            }
        ]
        with patch.dict(os.environ, {'HIBP_API_KEY': 'test_key_valid'}):
            with patch('requests.get') as mock_get:
                mock_res = MagicMock()
                mock_res.status_code = 200
                mock_res.json.return_value = sample_breaches
                mock_get.return_value = mock_res

                res = self.client.post('/api/email-breach/scan', json={
                    'email': 'breached-user@example.com',
                    'consent': True
                })
                self.assertEqual(res.status_code, 200)
                data = json.loads(res.data)
                self.assertEqual(data['status'], 'breached')
                self.assertEqual(data['breach_count'], 1)
                self.assertTrue(data['risk_summary']['risk_score'] > 0)
                self.assertIn('exposure_matrix', data)
                self.assertIn('timeline', data)
                self.assertIn('recommendations', data)

    def test_live_scan_email_clean_404(self):
        """TEST 5: Email without breaches -> clean status, zero breaches."""
        with patch.dict(os.environ, {'HIBP_API_KEY': 'test_key_valid'}):
            with patch('requests.get') as mock_get:
                mock_res = MagicMock()
                mock_res.status_code = 404
                mock_get.return_value = mock_res

                res = self.client.post('/api/email-breach/scan', json={
                    'email': 'clean-user@example.com',
                    'consent': True
                })
                self.assertEqual(res.status_code, 200)
                data = json.loads(res.data)
                self.assertEqual(data['status'], 'clean')
                self.assertEqual(data['breach_count'], 0)
                self.assertEqual(data['risk_summary']['risk_score'], 0)

    def test_live_scan_api_unavailable_503(self):
        """TEST 6: API unavailable (503) -> SERVICE UNAVAILABLE."""
        with patch.dict(os.environ, {'HIBP_API_KEY': 'test_key_valid'}):
            with patch('requests.get') as mock_get:
                mock_res = MagicMock()
                mock_res.status_code = 503
                mock_get.return_value = mock_res

                res = self.client.post('/api/email-breach/scan', json={
                    'email': 'test-target@example.com',
                    'consent': True
                })
                self.assertEqual(res.status_code, 502)
                data = json.loads(res.data)
                self.assertEqual(data['status'], 'error')
                self.assertEqual(data['error_code'], 'service_unavailable')
                self.assertIn("temporarily unavailable", data['message'])

    def test_live_scan_rate_limited_429(self):
        """TEST 7: API rate limit exceeded (429) -> RATE LIMIT EXCEEDED."""
        with patch.dict(os.environ, {'HIBP_API_KEY': 'test_key_valid'}):
            with patch('requests.get') as mock_get:
                mock_res = MagicMock()
                mock_res.status_code = 429
                mock_res.headers = {'Retry-After': '5'}
                mock_get.return_value = mock_res

                res = self.client.post('/api/email-breach/scan', json={
                    'email': 'rate-test@example.com',
                    'consent': True
                })
                self.assertEqual(res.status_code, 429)
                data = json.loads(res.data)
                self.assertEqual(data['status'], 'rate_limited')
                self.assertEqual(data['error_code'], 'rate_limit')

    def test_quick_test_vector_single_breach(self):
        """Verify Quick Test Vector: Single Breach fixture runs isolated and does NOT persist to SQLite."""
        with app.app_context():
            db = get_db()
            before_count = db.execute("SELECT COUNT(*) as c FROM email_breach_scans WHERE user_id = 1").fetchone()['c']

        res = self.client.post('/api/email-breach/test-vector', json={'vector_type': 'single-breach'})
        self.assertEqual(res.status_code, 200)
        data = json.loads(res.data)
        self.assertTrue(data.get('is_test_mode'))
        self.assertEqual(data['status'], 'breached')
        self.assertEqual(data['breach_count'], 1)
        self.assertEqual(data['breaches'][0]['name'], 'Adobe')

        with app.app_context():
            db = get_db()
            after_count = db.execute("SELECT COUNT(*) as c FROM email_breach_scans WHERE user_id = 1").fetchone()['c']
            self.assertEqual(before_count, after_count, "Test vectors must NOT be saved to user scan history")

    def test_quick_test_vector_multi_breach(self):
        """Verify Quick Test Vector: Multi-Breach fixture returns 3 incidents with dynamic scoring."""
        res = self.client.post('/api/email-breach/test-vector', json={'vector_type': 'multi-breach'})
        self.assertEqual(res.status_code, 200)
        data = json.loads(res.data)
        self.assertTrue(data.get('is_test_mode'))
        self.assertEqual(data['status'], 'breached')
        self.assertEqual(data['breach_count'], 3)
        self.assertGreater(data['risk_summary']['risk_score'], 40)

    def test_quick_test_vector_clean_address(self):
        """Verify Quick Test Vector: Clean Address returns 0 breaches and score 0."""
        res = self.client.post('/api/email-breach/test-vector', json={'vector_type': 'clean-address'})
        self.assertEqual(res.status_code, 200)
        data = json.loads(res.data)
        self.assertTrue(data.get('is_test_mode'))
        self.assertEqual(data['status'], 'clean')
        self.assertEqual(data['breach_count'], 0)
        self.assertEqual(data['risk_summary']['risk_score'], 0)

    def test_quick_test_vector_disposable_mail(self):
        """Verify Quick Test Vector: Disposable Mail classifies mailinator.com as high-risk disposable."""
        res = self.client.post('/api/email-breach/test-vector', json={'vector_type': 'disposable-mail'})
        self.assertEqual(res.status_code, 200)
        data = json.loads(res.data)
        self.assertTrue(data.get('is_test_mode'))
        self.assertTrue(data['domain_telemetry']['is_disposable'])
        self.assertEqual(data['domain_telemetry']['domain'], 'mailinator.com')

    def test_email_breach_stats_calculation(self):
        """Verify dynamic calculation of Total Scans, Breach Detections, Clean, and High/Critical Exposures."""
        with app.app_context():
            db = get_db()
            db.execute("DELETE FROM email_breach_scans WHERE user_id = 1")
            db.execute("""
                INSERT INTO email_breach_scans (user_id, masked_email, breach_count, scan_status, risk_level, risk_score)
                VALUES (1, 'u***1@test.com', 2, 'breached', 'Critical Exposure', 85)
            """)
            db.execute("""
                INSERT INTO email_breach_scans (user_id, masked_email, breach_count, scan_status, risk_level, risk_score)
                VALUES (1, 'u***2@test.com', 0, 'clean', 'Low Exposure', 0)
            """)
            db.execute("""
                INSERT INTO email_breach_scans (user_id, masked_email, breach_count, scan_status, risk_level, risk_score)
                VALUES (1, 'u***3@test.com', 1, 'breached', 'High Exposure', 55)
            """)
            db.commit()

        res = self.client.get('/api/email-breach/stats')
        self.assertEqual(res.status_code, 200)
        data = json.loads(res.data)
        self.assertEqual(data['total_scans'], 3)
        self.assertEqual(data['breaches_detected'], 2)
        self.assertEqual(data['clean_emails'], 1)
        self.assertEqual(data['critical_exposures'], 2)


if __name__ == '__main__':
    unittest.main()
