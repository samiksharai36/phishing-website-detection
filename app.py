"""
PhishGuard — Enterprise AI Phishing & URL Threat Detection Engine
-----------------------------------------------------------------
Run with:
    python -m streamlit run app.py
"""

import pickle
import re
import importlib
import numpy as np
import streamlit as st

# Import and dynamically reload feature module to clear Streamlit cache
try:
    import feature
    importlib.reload(feature)
    from feature import extract_features
except ImportError:
    def extract_features(url):
        st.error("❌ `feature.py` file missing! Please ensure `feature.py` is present in the project folder.")
        st.stop()

# ---------------- Page Configuration ----------------
st.set_page_config(
    page_title="PhishGuard | AI Threat Intelligence",
    page_icon="🛡️",
    layout="centered",
    initial_sidebar_state="collapsed",
)

# Clear Streamlit resource cache on load to ensure updated model & feature extraction
st.cache_resource.clear()

# ---------------- Session State Initialization ----------------
if "url_input" not in st.session_state:
    st.session_state["url_input"] = ""

# ---------------- Custom Professional CSS ----------------
st.markdown(
    """
    <style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&display=swap');

    html, body, [class*="css"] {
        font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
    }

    /* Container Spacing */
    .block-container {
        padding-top: 2rem;
        padding-bottom: 2.5rem;
        max-width: 780px;
    }

    /* Header Styling */
    .brand-header {
        text-align: center;
        margin-bottom: 2rem;
    }
    .brand-logo {
        display: inline-flex;
        align-items: center;
        justify-content: center;
        width: 60px;
        height: 60px;
        background: rgba(14, 165, 233, 0.1);
        border: 1px solid rgba(14, 165, 233, 0.3);
        border-radius: 16px;
        font-size: 28px;
        margin-bottom: 12px;
        box-shadow: 0 0 20px rgba(14, 165, 233, 0.15);
    }
    .brand-title {
        font-size: 2.2rem;
        font-weight: 700;
        letter-spacing: -0.02em;
        margin: 0;
        color: #F8FAFC;
    }
    .brand-subtitle {
        color: #94A3B8;
        font-size: 0.95rem;
        margin-top: 6px;
        font-weight: 400;
    }

    /* Input & Button Styling */
    .stTextInput input {
        border-radius: 10px !important;
        border: 1px solid #334155 !important;
        padding: 0.75rem 1rem !important;
        font-size: 0.95rem !important;
        background-color: #0F172A !important;
        color: #F8FAFC !important;
    }
    .stTextInput input:focus {
        border-color: #38BDF8 !important;
        box-shadow: 0 0 0 2px rgba(56, 189, 248, 0.2) !important;
    }

    /* Form Buttons */
    div[data-testid="stFormSubmitButton"] > button,
    .stButton > button {
        width: 100%;
        border-radius: 10px;
        height: 3rem;
        font-weight: 600;
        font-size: 0.95rem;
        background: linear-gradient(135deg, #0284C7, #2563EB);
        color: #FFFFFF;
        border: none;
        box-shadow: 0 4px 14px rgba(37, 99, 235, 0.3);
        transition: all 0.2s ease;
    }
    div[data-testid="stFormSubmitButton"] > button:hover,
    .stButton > button:hover {
        background: linear-gradient(135deg, #0369A1, #1D4ED8);
        box-shadow: 0 6px 20px rgba(37, 99, 235, 0.45);
        color: #FFFFFF;
        transform: translateY(-1px);
    }

    /* Verdict Card Styling */
    .verdict-card {
        border-radius: 14px;
        padding: 1.4rem 1.6rem;
        margin-top: 1.5rem;
        margin-bottom: 1.5rem;
        border: 1px solid transparent;
        display: flex;
        align-items: flex-start;
        gap: 1.1rem;
    }
    .verdict-safe {
        background: rgba(16, 185, 129, 0.08);
        border-color: rgba(16, 185, 129, 0.3);
    }
    .verdict-danger {
        background: rgba(239, 68, 68, 0.08);
        border-color: rgba(239, 68, 68, 0.3);
    }
    
    .verdict-badge-safe {
        background: #10B981;
        color: #FFFFFF;
        padding: 4px 10px;
        border-radius: 6px;
        font-size: 0.75rem;
        font-weight: 700;
        text-transform: uppercase;
        letter-spacing: 0.05em;
    }
    .verdict-badge-danger {
        background: #EF4444;
        color: #FFFFFF;
        padding: 4px 10px;
        border-radius: 6px;
        font-size: 0.75rem;
        font-weight: 700;
        text-transform: uppercase;
        letter-spacing: 0.05em;
    }

    .verdict-title-safe {
        color: #10B981;
        font-size: 1.25rem;
        font-weight: 700;
        margin: 6px 0 3px 0;
    }
    .verdict-title-danger {
        color: #EF4444;
        font-size: 1.25rem;
        font-weight: 700;
        margin: 6px 0 3px 0;
    }
    .verdict-desc {
        color: #94A3B8;
        font-size: 0.88rem;
        margin: 0;
        line-height: 1.45;
    }

    /* Footer Note */
    .footer-note {
        text-align: center;
        color: #64748B;
        font-size: 0.8rem;
        margin-top: 3rem;
        padding-top: 1.2rem;
        border-top: 1px solid #1E293B;
        line-height: 1.5;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

# ---------------- Header ----------------
st.markdown(
    """
    <div class="brand-header">
        <div class="brand-logo">🛡️</div>
        <h1 class="brand-title">PhishGuard Intelligence</h1>
        <p class="brand-subtitle">Machine Learning Powered URL Threat Analysis Engine</p>
    </div>
    """,
    unsafe_allow_html=True,
)

# ---------------- Model Loader ----------------
def load_model():
    try:
        with open("phishing_model.pkl", "rb") as f:
            return pickle.load(f)
    except FileNotFoundError:
        return None
    except Exception as e:
        st.error(f"Error loading model binary: {e}")
        return None

model = load_model()

if model is None:
    st.info("ℹ️ **Model status:** `phishing_model.pkl` is currently missing. Please run `python train_model.py` first.")

# ---------------- Input Form ----------------
with st.form(key="search_form", clear_on_submit=False):
    url_input = st.text_input(
        "Target URL",
        placeholder="Enter URL to inspect (e.g., https://www.google.com)",
        key="url_input",
        label_visibility="collapsed",
    )
    
    col_submit, col_clear = st.columns([4, 1])
    with col_submit:
        scan_btn = st.form_submit_button("Analyze Threat Profile")
    with col_clear:
        clear_btn = st.form_submit_button("Clear")

if clear_btn:
    st.session_state["url_input"] = ""
    st.rerun()

st.markdown(
    "<div style='font-size:0.8rem; color:#64748B; margin-top:-6px; margin-bottom:16px;'>"
    "💡 <b>Tip:</b> Press <code>Enter</code> or click <b>Analyze</b> to run scanning. "
    "Examples: <code>www.google.com</code>, <code>paypal-security-login.com</code>"
    "</div>",
    unsafe_allow_html=True,
)

def sanitize_url(raw_url: str) -> str:
    url = raw_url.strip().strip("'\"")
    url = re.sub(r'^(https?):?//?', r'\1://', url)
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url

# ---------------- Analysis Logic ----------------
if scan_btn:
    raw_url = st.session_state.get("url_input", "").strip()
    
    if not raw_url:
        st.warning("Please specify a target URL to analyze.")
    elif model is None:
        st.error("Engine offline: Model binary `phishing_model.pkl` unavailable. Run `python train_model.py`.")
    else:
        clean_url = sanitize_url(raw_url)

        with st.spinner("Extracting heuristics & evaluating model parameters..."):
            try:
                # Force fresh feature extraction reload
                importlib.reload(feature)
                
                # 1. Feature Extraction
                features = feature.extract_features(clean_url)
                features_arr = np.array(features).reshape(1, -1)

                # 2. Model Feature Shape Check
                if hasattr(model, "n_features_in_"):
                    expected_count = model.n_features_in_
                    actual_count = features_arr.shape[1]
                    if expected_count != actual_count:
                        st.error(
                            f"⚠️ **Feature Dimension Mismatch**: Model expects **{expected_count}** features, "
                            f"but `extract_features` returned **{actual_count}** features."
                        )
                        st.stop()

                # 3. Model Prediction
                prediction = model.predict(features_arr)[0]

                # 4. Probability Calculation
                proba_val = None
                if hasattr(model, "predict_proba"):
                    try:
                        probs = model.predict_proba(features_arr)[0]
                        classes = list(getattr(model, "classes_", [0, 1]))
                        if prediction in classes:
                            idx = classes.index(prediction)
                            proba_val = probs[idx]
                        else:
                            proba_val = probs[1] if len(probs) > 1 else probs[0]
                    except Exception:
                        proba_val = None

                is_phishing = (prediction == 1)
                confidence_pct = f"{proba_val * 100:.1f}%" if proba_val is not None else "High"

                # 5. Verdict Display
                if is_phishing:
                    st.markdown(
                        f"""
                        <div class="verdict-card verdict-danger">
                            <div>
                                <span class="verdict-badge-danger">Threat Detected</span>
                                <div class="verdict-title-danger">High Risk Phishing Website</div>
                                <p class="verdict-desc">
                                    This URL exhibits strong algorithmic indicators of a deceptive / spoofed web page.
                                    Do not enter credentials, passwords, or personal financial details.
                                </p>
                            </div>
                        </div>
                        """,
                        unsafe_allow_html=True,
                    )
                else:
                    st.markdown(
                        f"""
                        <div class="verdict-card verdict-safe">
                            <div>
                                <span class="verdict-badge-safe">Passed Verification</span>
                                <div class="verdict-title-safe">Legitimate Website Profile</div>
                                <p class="verdict-desc">
                                    No malicious URL structural patterns or domain spoofing heuristics were detected by the model.
                                </p>
                            </div>
                        </div>
                        """,
                        unsafe_allow_html=True,
                    )

                # 6. Metrics Summary Bar
                c1, c2, c3 = st.columns(3)
                with c1:
                    st.metric("Verdict", "Phishing" if is_phishing else "Legitimate")
                with c2:
                    st.metric("Model Confidence", confidence_pct)
                with c3:
                    st.metric("Total Heuristics", f"{len(features)} Features")

                st.markdown("---")

                # 7. Extracted Feature Inspection (Human-Readable Table)
                with st.expander("📊 Technical Feature Breakdown"):
                    feature_names_mapping = [
                        ("IP Address in Hostname", "Detects if URL uses raw IP address instead of domain name"),
                        ("Presence of '@' Symbol", "Checks if user-info prefix `@` is present in URL string"),
                        ("URL Character Length", "Evaluates long URL string anomalies often used in obfuscation"),
                        ("Directory Depth Level", "Measures subfolder depth count in path structure"),
                        ("Redirection '//' Check", "Detects unexpected protocol redirects in path"),
                        ("HTTPS Token in Domain", "Checks if 'https' string is embedded deceptively inside domain name"),
                        ("URL Shortener Engine", "Detects Bit.ly, TinyURL or other URL shortening wrappers"),
                        ("Hyphen (-) Prefix/Suffix", "Identifies domain name hyphenation spoofing tricks"),
                        ("DNS Record Availability", "Verifies WHOIS & active DNS registration status"),
                        ("Alexa / Web Traffic Rank", "Evaluates global domain popularity & traffic score"),
                        ("Domain Age", "Checks domain registration tenure"),
                        ("Domain Expiration", "Checks remaining domain lease timeframe"),
                        ("iFrame Redirection", "Detects hidden or zero-size HTML iFrames"),
                        ("MouseOver Manipulation", "Checks for status bar URL spoofing via JavaScript"),
                        ("Right Click Disabled", "Checks if right-click context menu is programmatically blocked"),
                        ("HTTP Forwarding Count", "Counts internal URL redirect hops"),
                    ]

                    table_rows = []
                    for i, val in enumerate(features):
                        if i < len(feature_names_mapping):
                            name, desc = feature_names_mapping[i]
                        else:
                            name, desc = f"Heuristic Parameter {i+1}", "Raw extracted feature metric"
                        
                        if val == 1:
                            val_str = "Detected / Flagged (1)"
                        elif val in [0, -1]:
                            val_str = "Normal / Clean (0)"
                        else:
                            val_str = str(val)

                        table_rows.append({
                            "Feature Name": name,
                            "Assessment": val_str,
                            "Description": desc
                        })

                    st.dataframe(table_rows, use_container_width=True, hide_index=True)

            except Exception as e:
                st.error(f"Analysis Error: {e}")

# ---------------- Footer Disclaimer ----------------
st.markdown(
    """
    <div class="footer-note">
        <b>PhishGuard Academic Research Project (NIELIT)</b><br>
        Machine Learning threat predictions are based on extracted heuristic parameters.
        Always verify security certificates and domain authenticities independently.
    </div>
    """,
    unsafe_allow_html=True,
)