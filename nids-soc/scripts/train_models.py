"""Entraîne et évalue les modèles : python scripts/train_models.py [--flows 20000] [--seed 42]"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from config import Config
from nids import db
from nids.ml import MODEL_LABELS, train_all

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--flows", type=int, default=20000)
    ap.add_argument("--seed", type=int, default=42)
    a = ap.parse_args()
    conn = db.init_db(Config.DATABASE_PATH)
    res = train_all(Config.MODEL_DIR, db.get_settings(conn), a.flows, a.seed, lambda m, p: print(f"[{p:3d}%] {m}"))
    for name, m in res["models"].items():
        db.save_metrics(conn, name, m)
    db.save_metrics(conn, "_dataset", {"dataset": res["dataset"], "headline": {}, "headline_kind": "", "params": {}})
    print("\nRésultats (jeu de test, détection binaire normal / attaque) :")
    print(f"{'Méthode':<18}{'Acc':>8}{'Prec':>8}{'Rec':>8}{'F1':>8}{'FPR':>8}")
    for name, m in res["models"].items():
        b = m["binary"]
        print(f"{MODEL_LABELS[name]:<18}{b['accuracy']:8.3f}{b['precision']:8.3f}{b['recall']:8.3f}{b['f1']:8.3f}{b['fpr']:8.3f}")
