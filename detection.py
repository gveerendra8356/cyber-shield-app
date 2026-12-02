"""Explainable indicators; links are inspected locally and never visited."""
import ipaddress
import re
from html.parser import HTMLParser
from urllib.parse import urlsplit


class EmailHTML(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.text, self.links = [], []
        self.hidden = 0

    def handle_starttag(self, tag, attrs):
        if tag in {'script', 'style'}:
            self.hidden += 1
        if tag == 'a':
            href = dict(attrs).get('href', '')
            if href.lower().startswith(('http://', 'https://')):
                self.links.append(href)

    def handle_endtag(self, tag):
        if tag in {'script', 'style'} and self.hidden:
            self.hidden -= 1

    def handle_data(self, data):
        if not self.hidden:
            self.text.append(data)


def html_content(value):
    parser = EmailHTML()
    parser.feed(value)
    return ' '.join(parser.text), parser.links


class Detector:
    def __init__(self, model_path, enabled=False):
        self.model = None
        self.model_status = 'disabled; using indicator rules'
        if enabled:
            try:
                import joblib
                # Only load operator-controlled local artifacts; pickle is executable.
                self.model = joblib.load(model_path)
                if not hasattr(self.model, 'predict_proba') or set(self.model.classes_) != {'ham', 'spam'}:
                    raise ValueError('Expected ham/spam classifier')
                self.model_status = 'active (primary): TF-IDF + logistic regression classifier'
            except Exception:
                self.model = None
                self.model_status = 'unavailable; using indicator rules (check model configuration)'

    def scan(self, text, extra_links=()):
        reasons = []
        links = list(dict.fromkeys([*re.findall(r'https?://[^\s<>"\)]+', text, flags=re.I), *extra_links]))[:100]
        for link in links:
            try:
                parsed = urlsplit(link)
                host = parsed.hostname or ''
                if parsed.username is not None:
                    reasons.append('A link contains user information before the destination hostname.')
                try:
                    ipaddress.ip_address(host)
                    reasons.append('A link uses an IP address instead of a domain name.')
                except ValueError:
                    pass
                if any(part.startswith('xn--') for part in host.split('.')):
                    reasons.append('A link uses an internationalized domain; check for look-alike characters.')
                if parsed.scheme == 'http':
                    reasons.append('A link uses unencrypted HTTP.')
            except ValueError:
                reasons.append('A link has an invalid hostname or URL structure.')
        lowered = text.lower()
        if re.search(r'\b(urgent|immediately|suspend(?:ed)?|within 24 hours)\b', lowered) and re.search(r'\b(password|verify|account|login|payment)\b', lowered):
            reasons.append('Urgent language is combined with an account, password, or payment request.')
        if re.search(r'\b(gift card|wire transfer|seed phrase|one.time (?:code|password))\b', lowered):
            reasons.append('The message mentions a sensitive payment method or secret; verify through a trusted channel.')
        rule_hits = len(reasons)
        probability = None
        if self.model is not None:
            # The machine-learning model is the primary classifier; the rules above
            # become supporting, human-readable explanations of its verdict.
            probability = float(self.model.predict_proba([text])[0][list(self.model.classes_).index('spam')])
            if probability >= 0.8:
                reasons.insert(0, f'Machine-learning model classified this message as phishing/spam with high confidence ({probability:.0%}).')
            elif probability >= 0.5:
                reasons.insert(0, f'Machine-learning model indicates likely phishing/spam ({probability:.0%} spam probability).')
            if probability >= 0.8 or (probability >= 0.5 and rule_hits >= 1) or rule_hits >= 2:
                severity = 'high'
            elif probability >= 0.5 or rule_hits >= 1:
                severity = 'medium'
            else:
                severity = 'info'
        else:
            # Fallback when no model is loaded: severity from the explainable rules.
            severity = 'high' if rule_hits >= 2 else 'medium' if rule_hits >= 1 else 'info'
        reasons = list(dict.fromkeys(reasons))
        suspicious = severity != 'info'
        return {'prediction': 'suspicious' if suspicious else 'no_indicators', 'severity': severity,
                'reasons': reasons, 'links': links, 'model_score': probability,
                'message': 'Potential spam/phishing indicators found.' if suspicious else 'No suspicious indicators detected. This does not establish that the email is safe.'}

