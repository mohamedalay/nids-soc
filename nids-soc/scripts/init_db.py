"""Crée la base SQLite (tables + paramètres par défaut) et le compte admin défini dans .env."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from config import Config
from nids import db

if __name__ == "__main__":
    conn = db.init_db(Config.DATABASE_PATH)
    if Config.ADMIN_PASSWORD:
        db.upsert_admin(conn, Config.ADMIN_USERNAME, Config.ADMIN_PASSWORD)
        print(f"Compte administrateur '{Config.ADMIN_USERNAME}' créé/mis à jour.")
    else:
        print("ADMIN_PASSWORD absent du .env : utilisez scripts/create_admin.py")
    print(f"Base prête : {Config.DATABASE_PATH}")
