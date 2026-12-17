"""Crée ou réinitialise un compte administrateur : python scripts/create_admin.py <login> [mot_de_passe]"""
import getpass
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from config import Config
from nids import db

if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("Usage : python scripts/create_admin.py <login> [mot_de_passe]")
    pw = sys.argv[2] if len(sys.argv) > 2 else getpass.getpass("Mot de passe : ")
    if len(pw) < 10:
        sys.exit("Mot de passe trop court (10 caractères minimum).")
    conn = db.init_db(Config.DATABASE_PATH)
    db.upsert_admin(conn, sys.argv[1], pw)
    print("Compte enregistré.")
