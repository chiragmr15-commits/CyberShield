"""Train and evaluate the Scikit-learn phishing URL model on the UCI PhiUSIIL dataset."""

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from ml.features import FEATURE_NAMES, extract_url_features  # noqa: E402

DATASET_PATH = BASE_DIR / 'ml' / 'data' / 'PhiUSIIL_Phishing_URL_Dataset.csv'
MODEL_PATH = BASE_DIR / 'ml' / 'models' / 'url_phishing_model.joblib'
METRICS_PATH = BASE_DIR / 'ml' / 'models' / 'model_metrics.json'


def train_and_evaluate():
    if not DATASET_PATH.exists():
        raise FileNotFoundError(
            f'Dataset not found at {DATASET_PATH}. Cannot train model without a labelled dataset.'
        )

    print(f'Loading dataset from {DATASET_PATH}...')
    df = pd.read_csv(DATASET_PATH, usecols=['URL', 'label']).dropna()
    df['URL'] = df['URL'].astype(str).str.strip()
    df = df[df['URL'] != '']

    raw_count = len(df)
    df['url_norm'] = df['URL'].str.lower()
    df = df.drop_duplicates(subset=['url_norm'], keep='first').reset_index(drop=True)
    dedup_removed = raw_count - len(df)
    print(f'Removed {dedup_removed} duplicate URL(s); remaining unique URLs: {len(df)}')

    # In PhiUSIIL: label 1 = legitimate, label 0 = phishing.
    # Convert to threat target: 1 = phishing, 0 = legitimate.
    y = (df['label'].astype(int) == 0).astype(int).to_numpy()
    urls = df['URL'].tolist()

    print(f'Extracting {len(FEATURE_NAMES)} static lexical features for {len(urls)} unique URLs...')
    X = np.array([extract_url_features(u) for u in urls], dtype=np.float32)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y
    )

    # Train Logistic Regression with balanced class weighting and standardized features
    lr_pipeline = Pipeline([
        ('scaler', StandardScaler()),
        ('clf', LogisticRegression(max_iter=1000, C=1.0, class_weight='balanced', random_state=42)),
    ])
    print('Training LogisticRegression (class_weight=balanced)...')
    lr_pipeline.fit(X_train, y_train)
    lr_pred = lr_pipeline.predict(X_test)

    lr_metrics = {
        'model_name': 'LogisticRegression',
        'accuracy': round(float(accuracy_score(y_test, lr_pred)), 4),
        'precision': round(float(precision_score(y_test, lr_pred)), 4),
        'recall': round(float(recall_score(y_test, lr_pred)), 4),
        'f1_score': round(float(f1_score(y_test, lr_pred)), 4),
        'confusion_matrix': confusion_matrix(y_test, lr_pred).tolist(),
    }

    # Train lightweight Random Forest baseline for comparison
    rf_model = RandomForestClassifier(
        n_estimators=100,
        max_depth=14,
        min_samples_leaf=5,
        class_weight='balanced_subsample',
        random_state=42,
        n_jobs=-1,
    )
    print('Training RandomForestClassifier (class_weight=balanced_subsample)...')
    rf_model.fit(X_train, y_train)
    rf_pred = rf_model.predict(X_test)

    rf_metrics = {
        'model_name': 'RandomForestClassifier',
        'accuracy': round(float(accuracy_score(y_test, rf_pred)), 4),
        'precision': round(float(precision_score(y_test, rf_pred)), 4),
        'recall': round(float(recall_score(y_test, rf_pred)), 4),
        'f1_score': round(float(f1_score(y_test, rf_pred)), 4),
        'confusion_matrix': confusion_matrix(y_test, rf_pred).tolist(),
    }

    # Select LogisticRegression (compact, interpretable, fast) unless RandomForest has meaningfully higher F1
    if rf_metrics['f1_score'] - lr_metrics['f1_score'] > 0.05:
        best_model = rf_model
        best_metrics = rf_metrics
        baseline_metrics = lr_metrics
    else:
        best_model = lr_pipeline
        best_metrics = lr_metrics
        baseline_metrics = rf_metrics

    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(
        {
            'model': best_model,
            'feature_names': FEATURE_NAMES,
            'model_name': best_metrics['model_name'],
        },
        MODEL_PATH,
        compress=3,
    )

    top_features = {}
    if best_metrics['model_name'] == 'LogisticRegression':
        coefs = best_model.named_steps['clf'].coef_[0]
        ranked = sorted(zip(FEATURE_NAMES, coefs), key=lambda x: abs(x[1]), reverse=True)
        top_features = {name: round(float(val), 4) for name, val in ranked[:10]}
    elif hasattr(best_model, 'feature_importances_'):
        ranked = sorted(
            zip(FEATURE_NAMES, best_model.feature_importances_),
            key=lambda x: x[1],
            reverse=True,
        )
        top_features = {name: round(float(val), 4) for name, val in ranked[:10]}

    report = {
        'dataset_name': 'PhiUSIIL Phishing URL Dataset (UCI ID 967)',
        'total_samples': int(len(y)),
        'duplicates_removed': int(dedup_removed),
        'phishing_samples': int(y.sum()),
        'legitimate_samples': int((1 - y).sum()),
        'train_samples': int(len(y_train)),
        'test_samples': int(len(y_test)),
        'feature_count': len(FEATURE_NAMES),
        'selected_model': best_metrics,
        'comparison_baseline': baseline_metrics,
        'top_features': top_features,
        'trained_at_utc': datetime.now(timezone.utc).isoformat(),
    }

    METRICS_PATH.write_text(json.dumps(report, indent=2), encoding='utf-8')
    print('\nEvaluation Summary:')
    print(json.dumps(report, indent=2))
    print(f'\nSaved model to {MODEL_PATH} ({MODEL_PATH.stat().st_size / 1024:.1f} KB)')


if __name__ == '__main__':
    train_and_evaluate()
