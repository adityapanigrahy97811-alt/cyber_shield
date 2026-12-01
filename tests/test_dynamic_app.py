"""
CyberShield 2.0 - Dynamic Transformation Integration Tests
==========================================================
Verifies all newly transformed dynamic endpoints, XAI integration,
Threat Intelligence service, pagination, filtering, and templates.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from app import app, FEATURE_NAMES
from services.explanation_service import explanation_engine
from services.threat_intel_service import get_threat_intelligence


class TestDynamicApp(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        app.config['TESTING'] = True
        app.config['SECRET_KEY'] = 'test-secret-key'
        cls.client = app.test_client()

    def setUp(self):
        # Authenticate session for client
        with self.client.session_transaction() as sess:
            sess['user_id'] = 1
            sess['username'] = 'admin'

    def test_routes_render(self):
        """Test all frontend templates render 200 OK with authenticated session."""
        for endpoint in ['/', '/logs', '/analytics', '/about']:
            res = self.client.get(endpoint)
            self.assertEqual(res.status_code, 200, f"Endpoint {endpoint} should return 200")
            html = res.get_data(as_text=True)
            self.assertIn("CYBERSHIELD", html)

    def test_scan_api_full_response(self):
        """Verify POST /api/scan generates predictions, XAI explanations, and threat intel."""
        test_url = "https://www.google.com/search?q=cybersecurity"
        res = self.client.post('/api/scan', json={'url': test_url})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()

        # Core predictions
        self.assertIn('prediction', data)
        self.assertIn('risk_score', data)
        self.assertIn('confidence', data)
        self.assertIn('features', data)
        self.assertEqual(len(data['features']), 20)

        # XAI checks
        self.assertIn('explanation', data)
        exp = data['explanation']
        self.assertIsNotNone(exp)
        narrative = exp.get('summary_narrative') or exp.get('narrative')
        self.assertIsNotNone(narrative)
        factors = exp.get('top_features') or exp.get('top_factors')
        self.assertIsNotNone(factors)
        self.assertGreater(len(factors), 0)

        # Threat Intel checks
        self.assertIn('threat_intel', data)
        ti = data['threat_intel']
        self.assertIsNotNone(ti)
        host = ti.get('hostname') or ti.get('domain')
        self.assertEqual(host, 'www.google.com')
        self.assertIn(ti.get('dns_status'), ['resolved', 'unresolved'])

    def test_scan_api_validation(self):
        """Test scan endpoint input validation."""
        # Empty URL
        res = self.client.post('/api/scan', json={'url': '   '})
        self.assertEqual(res.status_code, 400)
        self.assertIn('error', res.get_json())

        # Exceeds max length
        long_url = "https://example.com/" + ("a" * 4100)
        res2 = self.client.post('/api/scan', json={'url': long_url})
        self.assertEqual(res2.status_code, 400)
        self.assertIn('maximum length', res2.get_json()['error'])

        # Gibberish without domain extension
        res3 = self.client.post('/api/scan', json={'url': 'asdfghjk'})
        self.assertEqual(res3.status_code, 400)
        self.assertIn('Invalid URL format', res3.get_json()['error'])

        # URL with spaces
        res4 = self.client.post('/api/scan', json={'url': 'https://google .com'})
        self.assertEqual(res4.status_code, 400)
        self.assertIn('whitespace', res4.get_json()['error'])

        # Unsupported protocol
        res5 = self.client.post('/api/scan', json={'url': 'ftp://example.com'})
        self.assertEqual(res5.status_code, 400)
        self.assertIn('Invalid protocol', res5.get_json()['error'])

    def test_dashboard_activity(self):
        """Verify GET /api/dashboard/activity returns recent scans."""
        res = self.client.get('/api/dashboard/activity')
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        scans = data if isinstance(data, list) else data.get('recent_scans', [])
        self.assertIsInstance(scans, list)
        self.assertLessEqual(len(scans), 5)
        if scans:
            self.assertIn('url', scans[0])
            self.assertIn('prediction', scans[0])

    def test_logs_pagination_and_filtering(self):
        """Test GET /api/logs pagination, category filters, and search."""
        # Page 1 with limit 5
        res = self.client.get('/api/logs?page=1&limit=5&category=all')
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertIn('logs', data)
        self.assertIn('total', data)
        self.assertIn('page', data)
        self.assertIn('pages', data)
        self.assertLessEqual(len(data['logs']), 5)

        # Filter by category safe
        res_safe = self.client.get('/api/logs?category=safe')
        self.assertEqual(res_safe.status_code, 200)
        data_safe = res_safe.get_json()
        for log in data_safe['logs']:
            self.assertEqual(log['prediction'], 'safe')

    def test_single_log_forensic_detail(self):
        """Test GET /api/logs/<id> returns complete 20 features, explanation, and threat intel."""
        logs_res = self.client.get('/api/logs?page=1&limit=1')
        logs_data = logs_res.get_json()
        if logs_data['logs']:
            log_id = logs_data['logs'][0]['id']
            detail_res = self.client.get(f'/api/logs/{log_id}')
            self.assertEqual(detail_res.status_code, 200)
            detail = detail_res.get_json()
            self.assertIn('features', detail)
            self.assertEqual(len(detail['features']), 20)
            self.assertIn('explanation', detail)
            self.assertIn('threat_intel', detail)

        # Test non-existent log
        res_404 = self.client.get('/api/logs/999999')
        self.assertEqual(res_404.status_code, 404)

    def test_analytics_extended(self):
        """Test GET /api/analytics/extended across various timeframes."""
        for tf in ['7d', '30d', '90d', 'all']:
            res = self.client.get(f'/api/analytics/extended?timeframe={tf}')
            self.assertEqual(res.status_code, 200)
            data = res.get_json()
            self.assertIn('timeframe', data)
            total = data.get('overview', {}).get('total') if 'overview' in data else data.get('total_scans')
            self.assertIsNotNone(total)
            self.assertIn('risk_distribution', data)
            factors = data.get('top_characteristics') or data.get('top_threat_characteristics')
            self.assertIsInstance(factors, list)

    def test_passive_threat_intel_service(self):
        """Test standalone threat intelligence module with SSRF safety."""
        intel = get_threat_intelligence("https://www.google.com")
        self.assertIn(intel.get('hostname') or intel.get('domain'), ['www.google.com', 'google.com'])
        self.assertIn(intel.get('dns_status'), ['resolved', 'unresolved'])
        self.assertIn(intel.get('protocol'), ['HTTPS (TLS Encrypted)', 'https'])
        self.assertFalse(intel.get('has_suspicious_port'))

    def test_xai_explanation_engine(self):
        """Test SHAP explanation engine directly."""
        from app import load_models
        import numpy as np

        models = load_models()
        self.assertIn('rf', models)
        sample_vec = np.zeros((1, 20))
        sample_vec[0, 0] = 75   # url_length
        sample_vec[0, 12] = 4.2 # entropy
        sample_vec[0, 17] = 2   # suspicious_keyword_count

        exp = explanation_engine.explain_prediction(models['rf'], sample_vec, FEATURE_NAMES)
        narrative = exp.get('summary_narrative') or exp.get('narrative')
        factors = exp.get('top_features') or exp.get('top_factors')
        self.assertIsNotNone(narrative)
        self.assertIsNotNone(factors)
        self.assertIn('base_value', exp)
        self.assertGreater(len(factors), 0)

    def test_exact_dynamic_overview_and_architecture_endpoints(self):
        """Verify overview avg_risk/threat_rate, architecture live telemetry, and CSS cache-busting."""
        ov = self.client.get('/api/analytics/overview')
        self.assertEqual(ov.status_code, 200)
        ov_data = ov.get_json()
        self.assertIn('avg_risk', ov_data)
        self.assertIn('threat_rate', ov_data)
        self.assertGreaterEqual(ov_data['avg_risk'], 0)

        ext = self.client.get('/api/analytics/extended?timeframe=all')
        self.assertEqual(ext.status_code, 200)
        self.assertIn('avg_risk', ext.get_json()['overview'])

        arch = self.client.get('/api/architecture/live')
        self.assertEqual(arch.status_code, 200)
        arch_data = arch.get_json()
        self.assertIn('runtime', arch_data)
        self.assertIn('live_telemetry', arch_data)
        self.assertIn('hibp', arch_data)
        self.assertIn('model', arch_data)
        self.assertIn('python_version', arch_data['runtime'])

        home_html = self.client.get('/').get_data(as_text=True)
        self.assertIn('style.css?v=', home_html)


if __name__ == '__main__':
    unittest.main()
