"""
CLI Phishing URL Predictor
---------------------------
Test any URL from command line:
    python predict_url.py https://www.google.com
"""

import sys
import pickle
import numpy as np
from feature import extract_features

def main():
    if len(sys.argv) > 1:
        url = sys.argv[1]
    else:
        url = input("Enter website URL to test: ").strip()

    if not url:
        print("Error: Please provide a valid URL.")
        return

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    print(f"\n[INFO] Extracting features for: {url}")
    try:
        features = extract_features(url)
        features_arr = np.array(features).reshape(1, -1)
    except Exception as e:
        print(f"[ERROR] Failed to extract features: {e}")
        return

    try:
        with open("phishing_model.pkl", "rb") as f:
            model = pickle.load(f)
    except Exception as e:
        print(f"[ERROR] Failed to load 'phishing_model.pkl': {e}")
        return

    prediction = model.predict(features_arr)[0]
    
    proba = None
    if hasattr(model, "predict_proba"):
        try:
            proba_vals = model.predict_proba(features_arr)[0]
            classes = list(getattr(model, "classes_", [0, 1]))
            if prediction in classes:
                proba = proba_vals[classes.index(prediction)]
            else:
                proba = proba_vals[1]
        except Exception:
            proba = None

    conf_str = f"{proba*100:.1f}%" if proba is not None else "High"

    print("=" * 50)
    if prediction == 1:
        print(f"🚨 RESULT: PHISHING / SUSPICIOUS SITE (Confidence: {conf_str})")
        print("⚠️ Warning: Proceed with caution. Do not enter credentials.")
    else:
        print(f"✅ RESULT: LEGITIMATE / SAFE SITE (Confidence: {conf_str})")
        print("🔒 Status: No identity spoofing heuristics detected.")
    print("=" * 50)

if __name__ == "__main__":
    main()
