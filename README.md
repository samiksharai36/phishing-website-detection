# Phishing Website Detection using Machine Learning

**NIELIT Project | Python + Machine Learning**

## 📌 Project Overview
Ye project ek Machine Learning model banata hai jo kisi website/URL ko
uske features (jaise URL length, IP address ka use, HTTPS, sub-domains,
etc.) ke basis par **Phishing** ya **Legitimate** classify karta hai.

## 🎯 Objective
- Real-world cybersecurity problem (phishing attacks) ko ML se solve karna
- Multiple ML algorithms compare karna aur best accuracy wala model chunna
- Ek real-time URL checker banana

## 📂 Project Structure
```
phishing_project/
│── phishing.csv           # Dataset (Kaggle se download karke yahan daalein)
│── train_model.py         # Model training + evaluation script
│── predict_url.py         # Naye URL ko test karne ke liye script
│── requirements.txt       # Required Python libraries
│── phishing_model.pkl     # (auto-generated) trained model
│── model_comparison.png   # (auto-generated) accuracy comparison graph
│── confusion_matrix.png   # (auto-generated) confusion matrix
│── feature_importance.png # (auto-generated) top features graph
```

## 📊 Dataset
- Source: Kaggle — "Phishing Website Detector" dataset
- ~30 features (URL length, having_IP_Address, SSL state, sub-domain count, etc.)
- Target column: `Result` (-1 = Phishing, 1 = Legitimate)
- Dataset ko `phishing.csv` naam se project folder mein daalein

## ⚙️ Setup & Run
```bash
# 1. Libraries install karein
pip install -r requirements.txt

# 2. Model train karein
python train_model.py

# 3. Kisi bhi URL ko test karein
python predict_url.py
```

## 🧠 Algorithms Used
| Model | Kaam kaise karta hai |
|---|---|
| Logistic Regression | Simple linear classifier, baseline ke liye |
| Decision Tree | Rules ke form mein data ko split karta hai |
| Random Forest | Multiple decision trees ka ensemble, generally best accuracy |
| SVM | Data points ke beech best boundary dhundta hai |

## 📈 Results
`train_model.py` run karne ke baad `model_comparison.png` mein saare
models ki accuracy compare ho jaayegi, aur best model automatically
`phishing_model.pkl` mein save ho jaayega.

## 🗣️ Viva ke liye important points
1. **Phishing detection kyun important hai?** — Online frauds badh rahe
   hain, aur phishing sites banking/personal data churati hain.
2. **Features kaise kaam karte hain?** — URL ki characteristics (length,
   IP address, HTTPS, special symbols) legitimate aur fake sites mein
   alag hoti hain, isliye ML model in patterns se seekh leta hai.
3. **Best model kaunsa nikla aur kyun?** — Random Forest generally best
   perform karta hai kyunki ye multiple trees ka average leta hai, jisse
   overfitting kam hoti hai.
4. **Real-time use kaise hota hai?** — `predict_url.py` naye URL ke
   features nikal ke trained model se prediction leta hai.

## 🚀 Future Scope
- Browser extension bana ke real-time warning dena
- Deep learning (LSTM/CNN on URL characters) use karna
- Website content/HTML analysis bhi add karna (sirf URL nahi)
