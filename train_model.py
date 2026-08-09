"""
Phishing Website Detection using Machine Learning
--------------------------------------------------
NIELIT Project
Author: <Aapka Naam Yahan Likhein>

Dataset: Kaggle Phishing Websites Dataset
(https://www.kaggle.com/datasets/eswarchandt/phishing-website-detector)

Ye script:
1. Dataset load karta hai
2. Data preprocessing karta hai
3. Multiple ML models train karta hai (Logistic Regression, Decision Tree, Random Forest, SVM)
4. Sabki accuracy compare karta hai
5. Best model ko save karta hai (model.pkl) future predictions ke liye
6. Graphs bhi bana ke save karta hai (accuracy comparison, confusion matrix, feature importance)
"""

import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
import pickle

from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
from sklearn.linear_model import LogisticRegression
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.svm import SVC
from sklearn.metrics import accuracy_score, confusion_matrix, classification_report

# -------------------------------------------------
# STEP 1: Load Dataset
# -------------------------------------------------
# CSV file ko is script ke saath same folder mein rakhein
DATA_PATH = "phishing.csv"

print("[INFO] Dataset load ho raha hai...")
df = pd.read_csv(DATA_PATH)
print(f"[INFO] Dataset shape: {df.shape}")
print(df.head())

# -------------------------------------------------
# STEP 2: Basic Preprocessing
# -------------------------------------------------
# Agar dataset mein 'index' ya 'id' jaisa koi useless column ho to hata dein
for col in ["index", "id", "Index"]:
    if col in df.columns:
        df.drop(columns=[col], inplace=True)

# 'Domain' column text (website name) hai, ML model number se seekhta hai isliye hata dein
if "Domain" in df.columns:
    df.drop(columns=["Domain"], inplace=True)

# Missing values check
print("\n[INFO] Missing values per column:")
print(df.isnull().sum().sum(), "total missing values")
df.dropna(inplace=True)

# Target column ka naam (aapke dataset mein ye 'Label' hai)
TARGET_COL = "Label"
print(f"\n[INFO] Target column: {TARGET_COL}")

X = df.drop(columns=[TARGET_COL])
y = df[TARGET_COL]

# Agar target string form me hai (e.g. 'phishing'/'legitimate') to encode karein
if y.dtype == object:
    le = LabelEncoder()
    y = le.fit_transform(y)

# -------------------------------------------------
# STEP 3: Train-Test Split
# -------------------------------------------------
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)
print(f"\n[INFO] Training samples: {X_train.shape[0]}, Testing samples: {X_test.shape[0]}")

# -------------------------------------------------
# STEP 4: Train Multiple Models
# -------------------------------------------------
models = {
    "Logistic Regression": LogisticRegression(max_iter=1000),
    "Decision Tree": DecisionTreeClassifier(random_state=42),
    "Random Forest": RandomForestClassifier(n_estimators=200, random_state=42),
    "SVM": SVC(kernel="rbf", probability=True, random_state=42),
}

results = {}
trained_models = {}

for name, model in models.items():
    print(f"\n[TRAINING] {name} ...")
    model.fit(X_train, y_train)
    y_pred = model.predict(X_test)
    acc = accuracy_score(y_test, y_pred)
    results[name] = acc
    trained_models[name] = model
    print(f"[RESULT] {name} Accuracy: {acc*100:.2f}%")
    print(classification_report(y_test, y_pred))

# -------------------------------------------------
# STEP 5: Compare Models (Bar Chart)
# -------------------------------------------------
plt.figure(figsize=(8, 5))
names = list(results.keys())
scores = [v * 100 for v in results.values()]
bars = plt.bar(names, scores, color=["#4C72B0", "#55A868", "#C44E52", "#8172B2"])
plt.ylabel("Accuracy (%)")
plt.title("Model Comparison - Phishing Website Detection")
plt.ylim(0, 100)
for bar, score in zip(bars, scores):
    plt.text(bar.get_x() + bar.get_width()/2, score + 1, f"{score:.2f}%", ha="center")
plt.tight_layout()
plt.savefig("model_comparison.png")
print("\n[INFO] model_comparison.png saved")

# -------------------------------------------------
# STEP 6: Best Model Selection + Confusion Matrix
# -------------------------------------------------
best_model_name = max(results, key=results.get)
best_model = trained_models[best_model_name]
print(f"\n[BEST MODEL] {best_model_name} with accuracy {results[best_model_name]*100:.2f}%")

y_pred_best = best_model.predict(X_test)
cm = confusion_matrix(y_test, y_pred_best)

plt.figure(figsize=(5, 4))
sns.heatmap(cm, annot=True, fmt="d", cmap="Blues")
plt.title(f"Confusion Matrix - {best_model_name}")
plt.xlabel("Predicted")
plt.ylabel("Actual")
plt.tight_layout()
plt.savefig("confusion_matrix.png")
print("[INFO] confusion_matrix.png saved")

# -------------------------------------------------
# STEP 7: Feature Importance (agar Random Forest best hai)
# -------------------------------------------------
if best_model_name == "Random Forest":
    importances = best_model.feature_importances_
    feat_df = pd.DataFrame({"Feature": X.columns, "Importance": importances})
    feat_df = feat_df.sort_values("Importance", ascending=False).head(10)

    plt.figure(figsize=(8, 5))
    sns.barplot(x="Importance", y="Feature", data=feat_df, palette="viridis")
    plt.title("Top 10 Important Features")
    plt.tight_layout()
    plt.savefig("feature_importance.png")
    print("[INFO] feature_importance.png saved")

# -------------------------------------------------
# STEP 8: Save the Best Model
# -------------------------------------------------
with open("phishing_model.pkl", "wb") as f:
    pickle.dump(best_model, f)
print(f"\n[SAVED] Best model ({best_model_name}) 'phishing_model.pkl' ke naam se save ho gaya.")

print("\n[DONE] Training complete! Ab 'predict_url.py' use karke kisi bhi URL ko test kar sakte ho.")
