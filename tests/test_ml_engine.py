"""
CyberShield 2.0 - Phase 2 Automated Test Suite
================================================
Comprehensive verification for Machine Learning Detection Engine,
Feature Extraction Pipeline, and Prediction APIs.
"""

import os
import sys
import unittest
import numpy as np
import joblib

# Add project root to sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from model.train_model import extract_features, FEATURE_NAMES
from app import app, load_models


class TestCyberShieldMLEngine(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.models = load_models()
        assert 'rf' in cls.models, "Random Forest model must be available for testing"
        assert 'iso' in cls.models, "Isolation Forest model must be available for testing"
        cls.client = app.test_client()

    # 1. Normal HTTPS URL test
    def test_normal_https_url(self):
        url = "https://www.google.com/search?q=cybersecurity"
        feats = extract_features(url)
        vec = [[feats[n] for n in FEATURE_NAMES]]
        pred = self.models['rf'].predict(vec)[0]
        proba = self.models['rf'].predict_proba(vec)[0]
        self.assertEqual(pred, 0, "Normal HTTPS URL should be classified as safe (0)")
        self.assertGreater(proba[0], 0.70, "Safe probability should exceed 70%")

    # 2. Suspicious URL test
    def test_suspicious_url(self):
        url = "https://secure-login-account-update.xyz/verify.php"
        feats = extract_features(url)
        vec = [[feats[n] for n in FEATURE_NAMES]]
        pred = self.models['rf'].predict(vec)[0]
        self.assertEqual(pred, 1, "Phishing URL with suspicious TLD and keywords should be malicious (1)")

    # 3. IP-based URL test
    def test_ip_based_url(self):
        url = "http://192.168.1.100:8080/payload.exe"
        feats = extract_features(url)
        self.assertEqual(feats['has_ip_address'], 1, "IP address feature must be 1 for IPv4 host")
        vec = [[feats[n] for n in FEATURE_NAMES]]
        pred = self.models['rf'].predict(vec)[0]
        self.assertEqual(pred, 1, "IP-hosted executable URL should be malicious (1)")

    # 4. Long URL test
    def test_long_url(self):
        url = "https://example.com/search?param=" + "x" * 2000
        feats = extract_features(url)
        self.assertGreaterEqual(feats['url_length'], 2000)
        vec = [[feats[n] for n in FEATURE_NAMES]]
        # Prediction must run without error and output a valid float probability
        proba = self.models['rf'].predict_proba(vec)[0]
        self.assertTrue(0.0 <= proba[0] <= 1.0)
        self.assertTrue(0.0 <= proba[1] <= 1.0)

    # 5. Suspicious keywords test
    def test_suspicious_keywords(self):
        url = "https://bank-paypal-verify-account-update.com/signin"
        feats = extract_features(url)
        self.assertGreaterEqual(feats['num_suspicious_keywords'], 3)

    # 6. Suspicious TLD test
    def test_suspicious_tld(self):
        url = "http://claim-free-prize.xyz"
        feats = extract_features(url)
        self.assertEqual(feats['has_suspicious_tld'], 1, ".xyz must be recognized as suspicious TLD")
        
        # Must also recognize suspicious TLD when query params are attached
        url_with_query = "http://claim-free-prize.xyz?token=1234&session=abc"
        feats_query = extract_features(url_with_query)
        self.assertEqual(feats_query['has_suspicious_tld'], 1, "Suspicious TLD with query params must match")

    # 7. Encoded URL test
    def test_encoded_url(self):
        url = "https://example.com/%20test%2Fpath?param=%26%3D%40"
        feats = extract_features(url)
        vec = [[feats[n] for n in FEATURE_NAMES]]
        self.assertEqual(len(vec[0]), 20)
        self.assertFalse(any(np.isnan(v) or np.isinf(v) for v in vec[0]))

    # 8. Malformed URL test
    def test_malformed_url(self):
        malformed_urls = ["https://", "not_a_valid_url", "http:///path", "http://:80"]
        for u in malformed_urls:
            feats = extract_features(u)
            self.assertEqual(len(feats), 20, f"Malformed URL '{u}' must return exactly 20 features")
            vec = [[feats[n] for n in FEATURE_NAMES]]
            self.assertFalse(any(np.isnan(v) for v in vec[0]))

    # 9. Empty input test
    def test_empty_input(self):
        feats = extract_features("")
        self.assertEqual(feats['url_length'], 0)
        self.assertEqual(len(feats), 20)

    # 10. Repeated URL scans (Determinism test)
    def test_repeated_url_scans_deterministic(self):
        url = "https://www.youtube.com/watch?v=FrgeRkXlkc0&list=RDFrgeRkXlkc0"
        feats1 = extract_features(url)
        feats2 = extract_features(url)
        vec1 = [[feats1[n] for n in FEATURE_NAMES]]
        vec2 = [[feats2[n] for n in FEATURE_NAMES]]
        
        proba1 = self.models['rf'].predict_proba(vec1)[0]
        proba2 = self.models['rf'].predict_proba(vec2)[0]
        
        np.testing.assert_array_almost_equal(proba1, proba2, decimal=6,
            err_msg="Model predictions on identical URLs must be 100% deterministic")

    # 11. Unexpected feature values (no NaN / Inf)
    def test_unexpected_feature_values(self):
        test_inputs = ["", "http://localhost", "https://[::1]", "http://127.0.0.1:5000", "None"]
        for inp in test_inputs:
            feats = extract_features(inp)
            for k, v in feats.items():
                self.assertFalse(np.isnan(v), f"Feature {k} returned NaN for input '{inp}'")
                self.assertFalse(np.isinf(v), f"Feature {k} returned Inf for input '{inp}'")

    # 12. Feature structure and order identity between training and inference
    def test_feature_order_identity(self):
        url = "https://example.com/test"
        feats = extract_features(url)
        # Training structure: [feats[name] for name in FEATURE_NAMES]
        train_vec = [feats[name] for name in FEATURE_NAMES]
        # Inference structure: [[features[name] for name in FEATURE_NAMES]]
        infer_vec = [[feats[name] for name in FEATURE_NAMES]][0]
        self.assertEqual(train_vec, infer_vec, "Feature vector order between training and inference must be identical")
        self.assertEqual(len(train_vec), 20, "Feature vector must contain exactly 20 features")

    # 13. API Scan validation and error handling
    def test_api_scan_endpoint_validation(self):
        with self.client.session_transaction() as sess:
            sess['user_id'] = 1
            sess['username'] = 'admin'
        
        # Test empty URL
        res = self.client.post('/api/scan', json={'url': ''})
        self.assertEqual(res.status_code, 400)
        self.assertIn('error', res.json)

        # Test valid scan response structure
        res_valid = self.client.post('/api/scan', json={'url': 'https://google.com'})
        self.assertEqual(res_valid.status_code, 200)
        data = res_valid.json
        for field in ['url', 'prediction', 'risk_score', 'confidence', 'is_anomaly', 'features', 'malicious_probability']:
            self.assertIn(field, data, f"Response missing required field '{field}'")
        self.assertIn(data['prediction'], ['safe', 'suspicious', 'malicious'])
        self.assertTrue(0.0 <= data['risk_score'] <= 100.0)
        self.assertTrue(0.0 <= data['confidence'] <= 100.0)

    # 14. Model loading robustness
    def test_model_loading(self):
        models = load_models()
        self.assertIn('rf', models)
        self.assertIn('lr', models)
        self.assertIn('iso', models)
        self.assertIn('metrics', models)


if __name__ == '__main__':
    unittest.main()
