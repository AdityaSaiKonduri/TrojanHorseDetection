import pandas as pd
import numpy as np
import pickle
import joblib
from sklearn.metrics import confusion_matrix
from sklearn.model_selection import train_test_split

# Load dataset
print("Loading dataset...")
df = pd.read_csv("dataset/Trojan_Detection.csv")
df = df.rename(columns={'Unnamed: 0': 'id'})

# Drop non-predictive columns
drop_cols = [
    'Flow ID',
    ' Source IP',
    ' Source Port',
    ' Destination IP',
    ' Destination Port',
    ' Protocol',
    ' Timestamp',
    'id',
]
df = df.drop(columns=drop_cols)

# Filter and encode labels
df = df[df['Class'].isin(['Benign', 'Trojan'])]
df['Class'] = df['Class'].apply(lambda x: 0 if x == 'Benign' else 1).astype(int)

# Split features and target
X = df.drop('Class', axis=1)
y = df['Class']

# Train/test split (same random state for consistency)
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)

print(f"Test set size: {len(X_test)}")
print(f"Benign: {(y_test == 0).sum()}, Trojan: {(y_test == 1).sum()}\n")

# ==================== LIGHTGBM MODEL ====================
print("="*60)
print("LIGHTGBM CONFUSION MATRIX")
print("="*60)

with open('lightgbm_model.pkl', 'rb') as f:
    lgb_model = pickle.load(f)

lgb_predictions = lgb_model.predict(X_test)
lgb_predictions = (lgb_predictions >= 0.5).astype(int)

cm_lgb = confusion_matrix(y_test, lgb_predictions)
print(f"\n                Predicted")
print(f"              Benign  Trojan")
print(f"Actual Benign  {cm_lgb[0,0]:6d}  {cm_lgb[0,1]:6d}")
print(f"       Trojan  {cm_lgb[1,0]:6d}  {cm_lgb[1,1]:6d}\n")

# ==================== ISOLATION FOREST MODEL ====================
print("="*60)
print("ISOLATION FOREST CONFUSION MATRIX")
print("="*60)

iso_model = joblib.load('models/IsolationForest/isolation_forest_model.joblib')

iso_predictions_raw = iso_model.predict(X_test)
iso_predictions = np.where(iso_predictions_raw == -1, 1, 0)

cm_iso = confusion_matrix(y_test, iso_predictions)
print(f"\n                Predicted")
print(f"              Benign  Trojan")
print(f"Actual Benign  {cm_iso[0,0]:6d}  {cm_iso[0,1]:6d}")
print(f"       Trojan  {cm_iso[1,0]:6d}  {cm_iso[1,1]:6d}\n")

print("="*60)
