"""Reproducible demonstration models trained only on synthetic traffic."""
from functools import lru_cache
import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split
from sklearn.compose import ColumnTransformer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

FEATURES = ["status", "duration_ms", "bytes_sent"]


def dataset(seed, count):
    rng = np.random.default_rng(seed)
    y = rng.integers(0, 2, count)
    x = np.column_stack([
        np.where(y, rng.choice([200, 403, 500], count), rng.choice([200, 200, 404], count)),
        rng.lognormal(4 + y * 2, 0.8, count),
        rng.lognormal(7 + y * 2, 1.2, count),
    ])
    return x, y


@lru_cache(maxsize=1)
def trained():
    x, y = dataset(42, 1500)
    models = {
        "Random Forest": RandomForestClassifier(n_estimators=80, max_depth=8, random_state=42),
        "Deep MLP (32 → 16 → 8)": make_pipeline(StandardScaler(),
            MLPClassifier(hidden_layer_sizes=(32, 16, 8), max_iter=500, random_state=42, early_stopping=False)),
    }
    for model in models.values():
        model.fit(x, y)
    forest = IsolationForest(n_estimators=80, contamination=0.05, random_state=42).fit(x[y == 0])
    return models, forest


def predict(events):
    models, isolation = trained()
    x = np.array([[event[key] for key in FEATURES] for event in events])
    scores = {name: model.predict_proba(x)[:, 1] for name, model in models.items()}
    anomalies = isolation.predict(x)
    return [dict(evidence_id=e["id"], scores={name: round(float(values[i]), 4) for name, values in scores.items()},
                 anomaly=bool(anomalies[i] == -1)) for i, e in enumerate(events)]


def evaluate():
    models, isolation = trained()
    x, y = dataset(2026, 500)
    metrics = {name: classification_report(y, model.predict(x), output_dict=True, zero_division=0)
               for name, model in models.items()}
    metrics["Isolation Forest"] = classification_report(y, (isolation.predict(x) == -1).astype(int),
                                                       output_dict=True, zero_division=0)
    return {"training": "1500 synthetic examples, seed 42", "evaluation": "500 synthetic examples, seed 2026",
            "limitation": "Synthetic demonstration metrics do not establish real-world detection accuracy.",
            "features": FEATURES, "metrics": metrics}


def evaluate_labeled_rows(rows, dataset_name, label_column="label"):
    """Evaluate on bounded, user-supplied labeled rows with held-out stratified data."""
    if not 20 <= len(rows) <= 200000:
        raise ValueError("Provide between 20 and 200,000 labeled rows.")
    if label_column not in rows[0]:
        raise ValueError(f"Missing label column: {label_column}")
    labels = [str(row.get(label_column, "")).strip() for row in rows]
    if any(not label for label in labels) or len(set(labels)) < 2:
        raise ValueError("The selected label column must contain at least two nonempty classes.")
    available = [name for name in FEATURES if all(row.get(name) not in (None, "") for row in rows)]
    if not available:
        raise ValueError("Expected numeric columns: status, duration_ms, bytes_sent.")
    x = np.asarray([[float(row[name]) for name in available] for row in rows])
    classes, counts = np.unique(labels, return_counts=True)
    if counts.min() < 2:
        raise ValueError("Each class needs at least two examples for a stratified split.")
    x_train, x_test, y_train, y_test = train_test_split(x, labels, test_size=0.25,
        random_state=42, stratify=labels)
    candidates = {
        "Random Forest": RandomForestClassifier(n_estimators=100, class_weight="balanced", random_state=42),
        "Deep MLP (32 → 16 → 8)": make_pipeline(StandardScaler(),
            MLPClassifier(hidden_layer_sizes=(32, 16, 8), max_iter=300, early_stopping=True, random_state=42)),
    }
    try:
        from xgboost import XGBClassifier
        candidates["XGBoost"] = XGBClassifier(n_estimators=120, max_depth=5, learning_rate=0.08,
            eval_metric="mlogloss", n_jobs=2, random_state=42)
    except ImportError:
        pass
    results = {}
    for name, model in candidates.items():
        model.fit(x_train, y_train)
        results[name] = classification_report(y_test, model.predict(x_test), output_dict=True, zero_division=0)
    texts = [str(row.get("text", row.get("action", ""))) for row in rows]
    if any(text.strip() for text in texts):
        text_train, text_test, label_train, label_test = train_test_split(texts, labels,
            test_size=0.25, random_state=42, stratify=labels)
        text_model = make_pipeline(TfidfVectorizer(max_features=10000, ngram_range=(1, 2)),
                                   LogisticRegression(max_iter=500, class_weight="balanced"))
        text_model.fit(text_train, label_train)
        results["TF-IDF + Logistic Regression"] = classification_report(label_test,
            text_model.predict(text_test), output_dict=True, zero_division=0)
    return {"dataset": dataset_name, "label_column": label_column, "rows": len(rows),
            "split": "75% training / 25% stratified holdout, random_state=42",
            "classes": classes.tolist(), "features": available, "metrics": results,
            "limitations": "A single holdout score is not proof of generalization. Review leakage, dataset provenance, class imbalance, and scenario overlap."}
