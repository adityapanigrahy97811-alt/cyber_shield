"""
CyberShield 2.0 - Explainable AI (XAI) Service
===============================================
Generates local SHAP explanations for Random Forest URL predictions.
Provides mathematically grounded feature contributions and human-readable
security interpretations without fetching or executing target URLs.
"""

import time
import logging
import numpy as np

logger = logging.getLogger(__name__)

# Feature Display Names for UI and human comprehension
FEATURE_DISPLAY_NAMES = {
    'has_suspicious_tld': 'Suspicious Top-Level Domain',
    'num_suspicious_keywords': 'Phishing / Urgency Keywords',
    'has_ip_address': 'Raw IP-Based Host',
    'domain_length': 'Domain Character Length',
    'num_hyphens': 'Hyphen Count (Brand Spoofing)',
    'num_subdomains': 'Subdomain Depth',
    'url_entropy': 'Character Entropy (Randomness)',
    'digit_ratio': 'Digit-to-Character Ratio',
    'url_length': 'Total URL Length',
    'path_length': 'Path String Length',
    'is_https': 'HTTPS Protocol Usage',
    'num_dots': 'Dot Separator Count',
    'num_slashes': 'Slash Separator Count',
    'num_special_chars': 'Special Character Density',
    'num_digits': 'Digit Character Count',
    'num_underscores': 'Underscore Count',
    'num_equals': 'Query Parameter Assignments',
    'num_question_marks': 'Query Delimiter Count',
    'num_ampersands': 'Query Parameter Count',
    'num_at_symbols': 'Userinfo Indicator (@ Symbol)'
}


def generate_feature_narrative(feature_name: str, value: float, shap_val: float) -> str:
    """Generate human-readable cybersecurity interpretation for a specific feature contribution."""
    increases = shap_val > 0.0001
    decreases = shap_val < -0.0001

    if feature_name == 'has_suspicious_tld':
        if value > 0 and increases:
            return "Uses a high-risk top-level domain frequently associated with spam, phishing, or malware campaigns."
        elif value == 0 and decreases:
            return "Uses a standard, established top-level domain, reducing malicious risk."
        return "Top-level domain evaluation conformed to baseline expectations."

    elif feature_name == 'num_suspicious_keywords':
        if value > 0 and increases:
            return f"Contains {int(value)} security-sensitive or urgency keyword(s) commonly used in credential harvesting."
        elif value == 0 and decreases:
            return "Free of high-risk urgency tokens, account alerts, or phishing trigger words."
        return "Keyword density matches typical legitimate web endpoints."

    elif feature_name == 'has_ip_address':
        if value > 0 and increases:
            return "Targets a raw IP address instead of a domain name, commonly used to bypass domain reputation systems."
        elif value == 0 and decreases:
            return "Routes through a standard registered domain name rather than a raw IP host."
        return "Standard hostname routing."

    elif feature_name == 'url_entropy':
        if value > 4.2 and increases:
            return f"Elevated character entropy ({value:.2f}) indicates potential algorithmic domain generation (DGA) or obfuscation."
        elif value <= 4.2 and decreases:
            return f"Character randomness ({value:.2f}) aligns with standard readable language syntax."
        return f"Character entropy measured at {value:.2f}."

    elif feature_name == 'num_subdomains':
        if value >= 2 and increases:
            return f"Features {int(value)} subdomains, creating an unusually deep hierarchy often used to camouflage real destinations."
        elif value <= 1 and decreases:
            return "Subdomain hierarchy is standard and concise."
        return f"Contains {int(value)} subdomain level(s)."

    elif feature_name == 'num_hyphens':
        if value >= 2 and increases:
            return f"Contains {int(value)} hyphens, a technique frequently observed in brand impersonation and typosquatting."
        elif value < 2 and decreases:
            return "Normal hyphenation density without deceptive compound naming."
        return f"Contains {int(value)} hyphen(s)."

    elif feature_name == 'domain_length':
        if value > 22 and increases:
            return f"Unusually extended domain length ({int(value)} chars) characteristic of deceptive or squatting hostnames."
        elif value <= 22 and decreases:
            return f"Domain length ({int(value)} chars) fits conventional web naming standards."
        return f"Domain length is {int(value)} characters."

    elif feature_name == 'path_length':
        if value > 35 and increases:
            return f"Extended path length ({int(value)} chars) adds structural complexity."
        elif value <= 35 and decreases:
            return "Path length is standard."
        return f"Path segment is {int(value)} characters."

    elif feature_name == 'digit_ratio':
        if value > 0.15 and increases:
            return f"Elevated numeric ratio ({value * 100:.1f}%) suggests randomized identifiers or hex-encoded payload names."
        elif value <= 0.15 and decreases:
            return "Standard character-to-digit ratio."
        return f"Numeric ratio is {value * 100:.1f}%."

    elif feature_name == 'is_https':
        if value == 1:
            return "Uses encrypted HTTPS transport; note that modern phishing sites may also obtain SSL certificates."
        else:
            return "Uses unencrypted HTTP protocol, lacking transport-layer encryption."

    elif feature_name == 'url_length':
        if value > 80 and increases:
            return f"Lengthy total URL ({int(value)} chars) often used to conceal target parameters or script endpoints."
        elif value <= 80 and decreases:
            return f"Compact URL length ({int(value)} chars)."
        return f"Total length is {int(value)} characters."

    # General fallback for delimiter and punctuation counts
    if increases:
        return f"Higher-than-average '{FEATURE_DISPLAY_NAMES.get(feature_name, feature_name)}' increased the model's malicious prediction."
    elif decreases:
        return f"Standard '{FEATURE_DISPLAY_NAMES.get(feature_name, feature_name)}' reduced the model's malicious prediction."
    return f"Feature '{FEATURE_DISPLAY_NAMES.get(feature_name, feature_name)}' had a neutral effect."


class XAIExplanationEngine:
    """Singleton service for local Random Forest SHAP explanations."""

    def __init__(self):
        self._explainer = None
        self._cached_model_id = None
        self._shap_available = False

        try:
            import shap
            self.shap = shap
            self._shap_available = True
        except ImportError:
            self.shap = None
            logger.warning("SHAP library is not installed. Explanations will run in fallback mode.")

    def _get_explainer(self, model):
        """Lazily initialize or return cached TreeExplainer for the current model."""
        if not self._shap_available:
            return None

        model_id = id(model)
        if self._explainer is None or self._cached_model_id != model_id:
            try:
                self._explainer = self.shap.TreeExplainer(model)
                self._cached_model_id = model_id
            except Exception as e:
                logger.error(f"Failed to initialize SHAP TreeExplainer: {e}")
                return None

        return self._explainer

    def explain_prediction(self, model, feature_vector: np.ndarray, feature_names: list) -> dict:
        """
        Generate local feature contributions for a single URL prediction.

        Parameters:
            model: Trained Random Forest classifier.
            feature_vector: 2D numpy array of shape (1, n_features) in exact training order.
            feature_names: List of feature names corresponding to feature_vector columns.

        Returns:
            Structured dictionary with top positive and negative contributions,
            base value, latency, and human-readable narrative.
        """
        start_time = time.perf_counter()

        # Identify malicious class index from model
        if hasattr(model, 'classes_'):
            classes = list(model.classes_)
            malicious_class_idx = classes.index(1) if 1 in classes else len(classes) - 1
        else:
            malicious_class_idx = 1

        explainer = self._get_explainer(model)

        if explainer is None:
            return self._build_fallback_explanation(model, feature_vector, feature_names, malicious_class_idx, start_time)

        try:
            # Generate local explanation
            explanation = explainer(feature_vector)
            
            # Extract SHAP values for the malicious target class
            if len(explanation.values.shape) == 3:
                # Shape: (n_samples, n_features, n_classes)
                shap_values = explanation.values[0, :, malicious_class_idx]
                base_value = float(explanation.base_values[0, malicious_class_idx])
            elif len(explanation.values.shape) == 2:
                # Binary output single matrix
                shap_values = explanation.values[0, :]
                base_value = float(explanation.base_values[0])
            else:
                shap_values = explanation.values[0]
                base_value = float(explanation.base_values)

            # Build feature contribution list
            raw_values = feature_vector[0]
            feature_contributions = []

            for i, name in enumerate(feature_names):
                s_val = float(shap_values[i])
                f_val = float(raw_values[i])
                abs_val = abs(s_val)

                if s_val > 0.0001:
                    direction = "increases_malicious_prediction"
                elif s_val < -0.0001:
                    direction = "decreases_malicious_prediction"
                else:
                    direction = "neutral"

                if abs_val >= 0.08:
                    impact = "high"
                elif abs_val >= 0.03:
                    impact = "medium"
                elif abs_val >= 0.005:
                    impact = "low"
                else:
                    impact = "negligible"

                feature_contributions.append({
                    'feature': name,
                    'display_name': FEATURE_DISPLAY_NAMES.get(name, name),
                    'value': round(f_val, 4) if not f_val.is_integer() else int(f_val),
                    'shap_value': round(s_val, 4),
                    'abs_magnitude': round(abs_val, 4),
                    'direction': direction,
                    'impact': impact,
                    'explanation': generate_feature_narrative(name, f_val, s_val)
                })

            # Sort by absolute SHAP magnitude descending
            sorted_all = sorted(feature_contributions, key=lambda x: x['abs_magnitude'], reverse=True)
            top_5_overall = sorted_all[:5]

            # Top features increasing malicious prediction
            increasing_features = sorted(
                [f for f in feature_contributions if f['direction'] == 'increases_malicious_prediction'],
                key=lambda x: x['shap_value'],
                reverse=True
            )[:5]

            # Top features decreasing malicious prediction (contributing to safe classification)
            decreasing_features = sorted(
                [f for f in feature_contributions if f['direction'] == 'decreases_malicious_prediction'],
                key=lambda x: x['shap_value']
            )[:5]

            # Build high-level security narrative
            if increasing_features and increasing_features[0]['impact'] in ['high', 'medium']:
                top_factors = ", ".join([f['display_name'] for f in increasing_features[:3]])
                summary_narrative = (
                    f"Malicious prediction was primarily driven by: {top_factors}. "
                    "These characteristics indicate potential brand spoofing, credential phishing, or deceptive hosting."
                )
            else:
                safe_factors = ", ".join([f['display_name'] for f in decreasing_features[:3]]) if decreasing_features else "standard syntax"
                summary_narrative = (
                    f"Safe classification is reinforced by {safe_factors}. "
                    "No anomalous structural tokens or high-risk TLDs were detected."
                )

            latency_ms = round((time.perf_counter() - start_time) * 1000, 2)

            return {
                'status': 'success',
                'method': 'SHAP (TreeExplainer)',
                'explained_class': 'Malicious',
                'class_index': malicious_class_idx,
                'base_value': round(base_value, 4),
                'top_features': top_5_overall,
                'increasing_features': increasing_features,
                'decreasing_features': decreasing_features,
                'all_features': sorted_all,
                'summary_narrative': summary_narrative,
                'latency_ms': latency_ms
            }

        except Exception as e:
            logger.error(f"Error during SHAP prediction explanation: {e}", exc_info=True)
            return self._build_fallback_explanation(model, feature_vector, feature_names, malicious_class_idx, start_time, error=str(e))

    def _build_fallback_explanation(self, model, feature_vector, feature_names, malicious_class_idx, start_time, error=None):
        """Fallback mechanism if SHAP fails or is unavailable."""
        latency_ms = round((time.perf_counter() - start_time) * 1000, 2)
        fallback_features = []

        if hasattr(model, 'feature_importances_'):
            importances = model.feature_importances_
            raw_values = feature_vector[0]
            for i, name in enumerate(feature_names):
                f_val = float(raw_values[i])
                imp = float(importances[i])
                fallback_features.append({
                    'feature': name,
                    'display_name': FEATURE_DISPLAY_NAMES.get(name, name),
                    'value': f_val,
                    'shap_value': round(imp, 4),
                    'abs_magnitude': round(imp, 4),
                    'direction': 'neutral',
                    'impact': 'medium' if imp > 0.05 else 'low',
                    'explanation': f"Global model importance: {imp * 100:.1f}%."
                })

            fallback_features = sorted(fallback_features, key=lambda x: x['abs_magnitude'], reverse=True)[:5]

        return {
            'status': 'fallback',
            'method': 'Global Feature Importance (SHAP unavailable)',
            'explained_class': 'Malicious',
            'class_index': malicious_class_idx,
            'base_value': 0.5,
            'top_features': fallback_features,
            'increasing_features': [],
            'decreasing_features': [],
            'summary_narrative': "Local SHAP explanation encountered a fallback. Displaying global feature importances.",
            'latency_ms': latency_ms,
            'error': error
        }


# Global singleton instance for application use
explanation_engine = XAIExplanationEngine()
