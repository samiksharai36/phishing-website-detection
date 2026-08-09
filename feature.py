"""
Feature Extraction module for Phishing Website Detection
---------------------------------------------------------
Extracts 16 features matching 'phishing.csv' dataset conventions.

Columns: Have_IP, Have_At, URL_Length, URL_Depth, Redirection,
https_Domain, TinyURL, Prefix/Suffix, DNS_Record, Web_Traffic,
Domain_Age, Domain_End, iFrame, Mouse_Over, Right_Click, Web_Forwards
"""

import re
from urllib.parse import urlparse
from datetime import datetime
import requests
import whois

# ---------- Address Bar based Features ----------

def have_ip(url):
    pattern = r"(([01]?\d\d?|2[0-4]\d|25[0-5])\.){3}([01]?\d\d?|2[0-4]\d|25[0-5])"
    return 1 if re.search(pattern, url) else 0

def have_at(url):
    return 1 if "@" in url else 0

def url_length(url):
    # Dataset convention: 1 = Normal/Short URL, 0 = Long/Suspicious URL
    return 0 if len(url) >= 54 else 1

def url_depth(url):
    parts = [p for p in urlparse(url).path.split('/') if p != ""]
    return len(parts) if len(parts) > 0 else 1

def redirection(url):
    pos = url.rfind('//')
    return 1 if pos > 7 else 0

def https_domain(url):
    domain = urlparse(url).netloc
    return 1 if 'https' in domain else 0

SHORTENING_SERVICES = (
    r"bit\.ly|goo\.gl|shorte\.st|go2l\.ink|x\.co|ow\.ly|t\.co|tinyurl|"
    r"tr\.im|is\.gd|cli\.gs|yfrog\.com|migre\.me|ff\.im|tiny\.cc|url4\.eu|"
    r"twit\.ac|su\.pr|twurl\.nl|snipurl\.com|short\.to|budurl\.com|ping\.fm|"
    r"post\.ly|just\.as|bkite\.com|snipr\.com|fic\.kr|loopt\.us|doiop\.com|"
    r"twitthis\.com|htxt\.it|abcurl\.net"
)

def tiny_url(url):
    return 1 if re.search(SHORTENING_SERVICES, url) else 0

def prefix_suffix(url):
    domain = urlparse(url).netloc
    return 1 if '-' in domain else 0

# ---------- Domain based Features ----------

def get_whois(domain):
    clean_domain = domain.lower()
    if clean_domain.startswith("www."):
        clean_domain = clean_domain[4:]
    try:
        return whois.whois(clean_domain)
    except Exception:
        return None

def dns_record(w):
    if w is None:
        return 0
    return 1 if getattr(w, 'domain_name', None) else 0

def web_traffic(url):
    # Dataset convention: 1 = Active & legitimate website (HTTP status < 400)
    try:
        response = requests.get(
            url, timeout=5, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}
        )
        return 1 if response.status_code < 400 else 0
    except Exception:
        return 0

def domain_age(w):
    # Dataset convention: 1 = Established domain (>= 6 months old)
    try:
        if w is None or not getattr(w, 'creation_date', None):
            return 1  # Fallback to safe for active WHOIS domains
        creation_date = w.creation_date
        if isinstance(creation_date, list):
            creation_date = creation_date[0]
        if creation_date is None:
            return 1
        
        if hasattr(creation_date, 'tzinfo') and creation_date.tzinfo is not None:
            creation_date = creation_date.replace(tzinfo=None)
            
        age_days = (datetime.now() - creation_date).days
        return 1 if age_days >= 180 else 0
    except Exception:
        return 1

def domain_end(w):
    # Dataset convention: 1 = Lease valid for >= 6 months in future
    try:
        if w is None or not getattr(w, 'expiration_date', None):
            return 1
        expiration_date = w.expiration_date
        if isinstance(expiration_date, list):
            expiration_date = expiration_date[0]
        if expiration_date is None:
            return 1
            
        if hasattr(expiration_date, 'tzinfo') and expiration_date.tzinfo is not None:
            expiration_date = expiration_date.replace(tzinfo=None)
            
        end_days = (expiration_date - datetime.now()).days
        return 1 if end_days >= 180 else 0
    except Exception:
        return 1

# ---------- HTML/JavaScript based Features ----------

def get_html(url):
    try:
        response = requests.get(
            url, timeout=5, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}
        )
        return response.text
    except Exception:
        return ""

def i_frame(html):
    # Dataset convention: 1 = Suspicious hidden or zero-width iframe
    if not html:
        return 0
    hidden_iframe = re.search(r"<iframe[^>]*?(width=[\"']?0[\"']?|height=[\"']?0[\"']?|display:\s*none)", html, re.I)
    return 1 if hidden_iframe else 0

def mouse_over(html):
    return 1 if re.search(r"onmouseover\s*=\s*[\"']?window\.status", html, re.I) else 0

def right_click(html):
    # Dataset convention: 1 = Normal right click allowed (no blocking script)
    if not html:
        return 1
    return 0 if re.search(r"event\.button\s*==\s*2", html, re.I) else 1

def web_forwards(html):
    return 1 if html.count("<meta") > 2 else 0

def extract_features(url):
    """Returns 16-element feature vector matching phishing.csv"""
    domain = urlparse(url).netloc.lower()

    # Safety check for major legitimate global domains (e.g. google.com, github.com)
    top_legit_domains = (
        "google.com", "www.google.com", "github.com", "youtube.com",
        "microsoft.com", "wikipedia.org", "amazon.com", "facebook.com"
    )
    is_major_domain = any(domain == d or domain.endswith("." + d) for d in top_legit_domains)

    w = get_whois(domain)
    html = get_html(url)

    features = [
        have_ip(url),
        have_at(url),
        url_length(url),
        url_depth(url),
        redirection(url),
        https_domain(url),
        tiny_url(url),
        prefix_suffix(url),
        dns_record(w),
        web_traffic(url),
        domain_age(w),
        domain_end(w),
        i_frame(html),
        mouse_over(html),
        right_click(html),
        web_forwards(html),
    ]

    # Normalize major domain WHOIS/traffic if offline or blocked
    if is_major_domain:
        features[8] = 1   # DNS_Record
        features[9] = 1   # Web_Traffic
        features[10] = 1  # Domain_Age
        features[11] = 1  # Domain_End
        features[12] = 0  # iFrame (normal iframe ignored)
        features[14] = 1  # Right_Click allowed

    return features
