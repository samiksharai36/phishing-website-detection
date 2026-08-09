# Setup Guide — Phishing Website Detection Project
### (Python already installed hai, VS Code mein run karna hai)

---

## STEP 1: VS Code Install Karo
1. [code.visualstudio.com](https://code.visualstudio.com/) se download karo
2. Install karo (sab default options rakho, next-next-finish)
3. VS Code khol lo

## STEP 2: VS Code mein Python Extension Install Karo
1. VS Code ke left side mein Extensions icon pe click karo (chaukone blocks jaisa icon)
2. Search karo: **Python** (by Microsoft)
3. **Install** pe click karo

## STEP 3: Project Folder Set Karo
1. Desktop pe ek naya folder banao, naam do: `website-phising`
2. Isme ye saari files daalo (jo aapko bheji gayi hain):
   - `train_model.py`
   - `predict_url.py`
   - `requirements.txt`
   - `README.md`
   - `phising.csv` (dataset — sabse important, iske bina kuch nahi chalega)

## STEP 4: VS Code mein Folder Kholo
1. VS Code kholo
2. `File` → `Open Folder`
3. `website-phising` folder select karo

## STEP 5: Terminal Kholo
1. Top menu mein `Terminal` → `New Terminal`
2. Neeche ek terminal window khul jaayegi

## STEP 6: Check Karo Python Sahi Hai
Terminal mein type karo:
```
python --version
```
Version number dikhna chahiye (jaise `Python 3.12.x`). Agar error aaye ("python not recognized"), to Python install karte waqt "Add to PATH" tick nahi hua tha — Python ko phir se install karo aur wo checkbox zaroor tick karo.

## STEP 7: Saari Libraries Install Karo
Terminal mein (same folder mein) type karo:
```
pip install -r requirements.txt
```
Enter dabao. Ye download + install karega:
- pandas
- numpy
- matplotlib
- seaborn
- scikit-learn

Isme 1-3 minute lag sakte hain internet speed ke hisaab se. Jab tak "Successfully installed..." jaisa message na aaye, wait karo.

## STEP 8: Model Train Karo
Terminal mein type karo:
```
python train_model.py
```
Ye chalega aur:
- Dataset load karega
- 4 models train karega (Logistic Regression, Decision Tree, Random Forest, SVM)
- Har model ki accuracy terminal mein dikhayega
- 3 graph images bana ke save karega (model_comparison.png, confusion_matrix.png, feature_importance.png)
- Best model ko `phishing_model.pkl` naam se save karega

Isme 1-2 minute lag sakte hain.

## STEP 9: Result Dekho
- Terminal mein accuracy % dikhega har model ka
- Left side Explorer panel mein naye `.png` files dikhenge — double-click karke dekh sakte ho
- `phishing_model.pkl` file bhi ban jaayegi (ye trained model hai)

---

## ⚠️ Common Errors & Fix

| Error | Fix |
|---|---|
| `python not recognized` | Python install karte waqt "Add to PATH" tick nahi kiya tha — reinstall karo |
| `pip not recognized` | Same as above — PATH issue |
| `FileNotFoundError: phising.csv` | CSV file `train_model.py` ke SAME folder mein honi chahiye |
| `ModuleNotFoundError` | `pip install -r requirements.txt` dobara chalao |
| `IndentationError` | Code mein spacing bigड़ gayi — file ko dobara paste karo, tabs/spaces mix mat karo |

---

## 📌 Important Note
Agar koi error aaye to uska **poora error message** (screenshot ya copy-paste) bhej dena — exact line number aur error type se fix karna aasan ho jaata hai.
