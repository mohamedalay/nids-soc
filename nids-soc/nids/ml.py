"""Entraînement, évaluation et chargement des modèles ML (Random Forest, Decision Tree, Isolation Forest)."""
import json
import threading
import time
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score, precision_score,
                             recall_score)
from sklearn.model_selection import cross_val_score
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier

from .features import CLASSES, FEATURES, feature_matrix
from .signatures import SignatureEngine
from .traffic_gen import LabTrafficGenerator

MODEL_NAMES = ["random_forest", "decision_tree", "isolation_forest"]
MODEL_LABELS = {"random_forest": "Random Forest", "decision_tree": "Decision Tree",
                "isolation_forest": "Isolation Forest", "signature": "Signature-Based"}
MODEL_KIND = {"random_forest": "Supervisé (multi-classes)", "decision_tree": "Supervisé (multi-classes)",
              "isolation_forest": "Non supervisé (anomalies)", "signature": "Règles expertes"}


def _binary_metrics(y_true_attack, y_pred_attack):
    yt, yp = np.asarray(y_true_attack, bool), np.asarray(y_pred_attack, bool)
    tn, fp, fn, tp = confusion_matrix(yt, yp, labels=[False, True]).ravel()
    d = lambda a, b: float(a / b) if b else 0.0
    prec, rec = d(tp, tp + fp), d(tp, tp + fn)
    return {"accuracy": d(tp + tn, tp + tn + fp + fn), "precision": prec, "recall": rec,
            "f1": d(2 * prec * rec, prec + rec), "fpr": d(fp, fp + tn), "fnr": d(fn, fn + tp),
            "tp": int(tp), "fp": int(fp), "tn": int(tn), "fn": int(fn),
            "confusion": [[int(tn), int(fp)], [int(fn), int(tp)]]}


def _multi_metrics(y_true, y_pred):
    labels = CLASSES
    return {"accuracy": float(accuracy_score(y_true, y_pred)),
            "precision": float(precision_score(y_true, y_pred, labels=labels, average="weighted", zero_division=0)),
            "recall": float(recall_score(y_true, y_pred, labels=labels, average="weighted", zero_division=0)),
            "f1": float(f1_score(y_true, y_pred, labels=labels, average="weighted", zero_division=0)),
            "f1_macro": float(f1_score(y_true, y_pred, labels=labels, average="macro", zero_division=0)),
            "labels": labels,
            "confusion": confusion_matrix(y_true, y_pred, labels=labels).tolist(),
            "per_class": {c: {"precision": float(precision_score(y_true, y_pred, labels=[c], average=None, zero_division=0)[0]),
                              "recall": float(recall_score(y_true, y_pred, labels=[c], average=None, zero_division=0)[0]),
                              "f1": float(f1_score(y_true, y_pred, labels=[c], average=None, zero_division=0)[0])}
                          for c in labels}}


def _time_split(df, seed, test_size=0.3, block=120):
    """Découpe par blocs de temps : évite que des flux d'une même attaque se retrouvent des deux côtés."""
    rng = np.random.default_rng(seed)
    blocks = (df["ts"] // block).astype(int)
    uniq = np.unique(blocks)
    for _ in range(50):
        test_blocks = set(rng.choice(uniq, size=max(1, int(len(uniq) * test_size)), replace=False))
        mask = blocks.isin(test_blocks).to_numpy()
        if set(df.loc[mask, "true_label"]) >= set(CLASSES) and set(df.loc[~mask, "true_label"]) >= set(CLASSES):
            return ~mask, mask
    rng_idx = rng.random(len(df)) < test_size
    return ~rng_idx, rng_idx


def _single_latency_ms(predict, X, n=200):
    """Latence moyenne d'une prédiction unitaire (ms), mesurée sur n flux."""
    rows = X.iloc[:n]
    t0 = time.perf_counter()
    for i in range(len(rows)):
        predict(rows.iloc[[i]])
    return (time.perf_counter() - t0) / max(len(rows), 1) * 1000


def train_all(model_dir, settings, n_flows=20000, seed=42, progress=None):
    """Entraîne les 3 modèles, évalue aussi les signatures, sauvegarde tout et retourne les métriques."""
    say = progress or (lambda *_: None)
    model_dir = Path(model_dir); model_dir.mkdir(parents=True, exist_ok=True)
    say("Génération du jeu de données synthétique…", 5)
    df = LabTrafficGenerator(seed).build_dataset(n_flows)
    X, y = feature_matrix(df), df["true_label"].to_numpy()
    tr, te = _time_split(df, seed)
    Xtr, Xte, ytr, yte = X[tr], X[te], y[tr], y[te]
    y_att_te = yte != "normal"
    dataset = {"n_flows": int(len(df)), "n_train": int(tr.sum()), "n_test": int(te.sum()), "seed": seed,
               "class_counts": {c: int((y == c).sum()) for c in CLASSES}, "features": FEATURES,
               "split": "blocs temporels de 120 s (70 % / 30 %)", "source": "trafic synthétique de laboratoire"}
    results = {}

    specs = {
        "random_forest": RandomForestClassifier(n_estimators=120, max_depth=14, class_weight="balanced",
                                                random_state=seed, n_jobs=-1),
        "decision_tree": DecisionTreeClassifier(max_depth=10, class_weight="balanced", random_state=seed),
    }
    for i, (name, model) in enumerate(specs.items()):
        say(f"Entraînement {MODEL_LABELS[name]}…", 20 + i * 25)
        t0 = time.perf_counter(); model.fit(Xtr, ytr); train_s = time.perf_counter() - t0
        t0 = time.perf_counter(); pred = model.predict(Xte); batch_s = time.perf_counter() - t0
        cv = cross_val_score(type(model)(**model.get_params()), Xtr, ytr, cv=3, scoring="f1_weighted")
        m = _multi_metrics(yte, pred)
        m.update({"headline": {k: m[k] for k in ("accuracy", "precision", "recall", "f1")}, "headline_kind": "multi-classes (pondéré)",
                  "binary": _binary_metrics(y_att_te, pred != "normal"),
                  "train_seconds": train_s, "predict_ms_per_1000": batch_s / len(Xte) * 1000 * 1000,
                  "predict_ms_single": _single_latency_ms(model.predict, Xte),
                  "cv_f1_mean": float(cv.mean()), "cv_f1_std": float(cv.std()),
                  "importance": sorted(zip(FEATURES, map(float, model.feature_importances_)), key=lambda t: -t[1]),
                  "params": {k: v for k, v in model.get_params().items() if k in ("n_estimators", "max_depth", "class_weight", "random_state")}})
        results[name] = m
        joblib.dump(model, model_dir / f"{name}.joblib")

    say("Entraînement Isolation Forest (trafic normal uniquement)…", 70)
    iso = make_pipeline(StandardScaler(), IsolationForest(n_estimators=150, contamination=0.03, random_state=seed, n_jobs=-1))
    t0 = time.perf_counter(); iso.fit(Xtr[ytr == "normal"]); train_s = time.perf_counter() - t0
    t0 = time.perf_counter(); iso_pred = iso.predict(Xte) == -1; batch_s = time.perf_counter() - t0
    b = _binary_metrics(y_att_te, iso_pred)
    results["isolation_forest"] = {
        "headline": {k: b[k] for k in ("accuracy", "precision", "recall", "f1")}, "headline_kind": "binaire (normal / anomalie)",
        "binary": b, "train_seconds": train_s, "predict_ms_per_1000": batch_s / len(Xte) * 1000 * 1000,
        "predict_ms_single": _single_latency_ms(lambda r: iso.predict(r), Xte),
        "params": {"n_estimators": 150, "contamination": 0.03, "random_state": seed}}
    joblib.dump(iso, model_dir / "isolation_forest.joblib")

    say("Évaluation des signatures…", 85)
    sig_df = df[te].copy()
    t0 = time.perf_counter(); sig_pred, _ = SignatureEngine(settings).apply(sig_df); sig_s = time.perf_counter() - t0
    sb = _binary_metrics(y_att_te, sig_pred != "normal")
    sm = _multi_metrics(yte, sig_pred)
    sm.update({"headline": {k: sb[k] for k in ("accuracy", "precision", "recall", "f1")}, "headline_kind": "binaire (normal / attaque)",
               "binary": sb, "train_seconds": 0.0, "predict_ms_per_1000": sig_s / len(sig_df) * 1e6,
               "predict_ms_single": sig_s / len(sig_df) * 1000, "params": {"règles": 4}})
    results["signature"] = sm

    meta = {"trained_at": time.time(), "dataset": dataset, "features": FEATURES}
    (model_dir / "metadata.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    say("Terminé", 100)
    return {"dataset": dataset, "models": results}


class ModelRegistry:
    """Charge les modèles depuis le disque (thread-safe) et expose predict()."""

    def __init__(self, model_dir):
        self.dir = Path(model_dir)
        self._models, self._lock = {}, threading.Lock()

    def reload(self):
        with self._lock:
            self._models = {}
            for name in MODEL_NAMES:
                p = self.dir / f"{name}.joblib"
                if p.exists():
                    self._models[name] = joblib.load(p)

    def available(self):
        with self._lock:
            return sorted(self._models)

    def predict(self, name, df):
        """Retourne (labels, confiance 0-1). Isolation Forest -> 'anomaly' / 'normal'."""
        with self._lock:
            model = self._models.get(name)
        n = len(df)
        if model is None or n == 0:
            return np.full(n, "n/a", dtype=object), np.zeros(n)
        X = feature_matrix(df)
        if name == "isolation_forest":
            score = -model.decision_function(X)  # > 0 = plus anormal
            labels = np.where(model.predict(X) == -1, "anomaly", "normal").astype(object)
            return labels, np.clip(0.5 + score * 2, 0, 1)
        proba = model.predict_proba(X)
        idx = proba.argmax(axis=1)
        return model.classes_[idx].astype(object), proba.max(axis=1)
