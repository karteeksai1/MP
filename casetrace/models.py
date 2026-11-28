"""Reproducible demonstration models trained only on synthetic traffic."""
from functools import lru_cache
import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import classification_report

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
