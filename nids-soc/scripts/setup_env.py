"""Crée le fichier .env (clé secrète aléatoire + mot de passe admin saisi) : python scripts/setup_env.py"""
import getpass
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

if __name__ == "__main__":
    target = ROOT / ".env"
    if target.exists():
        sys.exit(".env existe déjà : supprimez-le d'abord si vous voulez le régénérer.")
    login = input("Identifiant administrateur [admin] : ").strip() or "admin"
    while True:
        pw = getpass.getpass("Mot de passe administrateur (10 caractères min.) : ")
        if len(pw) >= 10 and pw != pw.lower():
            break
        print("Trop faible : 10 caractères minimum, avec au moins une majuscule.")
    text = (ROOT / ".env.example").read_text(encoding="utf-8")
    out = []
    for line in text.splitlines():
        if line.startswith("SECRET_KEY="):
            line = f"SECRET_KEY={secrets.token_hex(32)}"
        elif line.startswith("ADMIN_USERNAME="):
            line = f"ADMIN_USERNAME={login}"
        elif line.startswith("ADMIN_PASSWORD="):
            line = f"ADMIN_PASSWORD={pw}"
        out.append(line)
    target.write_text("\n".join(out) + "\n", encoding="utf-8")
    print(".env créé. Ne le partagez pas et ne le publiez jamais (déjà exclu par .gitignore).")
