"""Remplit la base avec un historique de trafic SYNTHÉTIQUE de laboratoire : python scripts/seed_demo.py [jours]"""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from config import Config
from nids import db
from nids.detector import process_flows
from nids.features import WindowAggregator
from nids.ml import ModelRegistry
from nids.traffic_gen import LabTrafficGenerator

if __name__ == "__main__":
    days = int(sys.argv[1]) if len(sys.argv) > 1 else 7
    conn = db.init_db(Config.DATABASE_PATH)
    reg = ModelRegistry(Config.MODEL_DIR); reg.reload()
    if not reg.available():
        sys.exit("Aucun modèle : lancez d'abord scripts/train_models.py")
    settings, agg = db.get_settings(conn), None
    agg = WindowAggregator(float(settings["window_seconds"]))
    for i, flows in enumerate(LabTrafficGenerator(int(time.time()) % 100000).history(time.time(), days)):
        process_flows(conn, flows, "simulation", settings, reg, agg, now=max(f["ts"] for f in flows))
        if i % 24 == 0:
            print(f"Jour {i // 24 + 1}/{days}")
    print("Historique de laboratoire généré.")
