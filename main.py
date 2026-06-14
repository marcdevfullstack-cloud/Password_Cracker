"""
Password Cracker - Audit de robustesse des mots de passe.

Utilisation :
  # Cracker un seul hash (type auto-detecte)
  python main.py -H 5f4dcc3b5aa765d61d8327deb882cf99

  # Cracker une liste de hashes depuis un fichier
  python main.py -f hashes.txt -w wordlists/rockyou.txt

  # Mode hybride (dict + variantes numeriques)
  python main.py -H <hash> -w wordlists/common.txt --mode hybrid

  # Force brute sur MD5 (longueur 4-6, chiffres uniquement)
  python main.py -H <hash> --mode bruteforce --charset 0123456789 --min 4 --max 6

  # Specifier le type de hash manuellement
  python main.py -H <hash> -w wordlists/common.txt --type sha256
"""

import argparse
import string
import sys
import time

from hasher   import HashType, identify
from cracker  import crack_one, crack_list
from reporter import PDFReporter


BANNER = r"""
  ____  ____   ____  ____  __ ____   ___  ____  ____
 |    \|    | /    ||    \|  |    \ /  _]|    ||    \
 |  o  )  | ||  o  ||  o  )  |  D  (  [_ )  ( |  D  )
 |   _/|  | ||     ||   _/|  |    / \__  \  ) |    /
 |  |  |  | ||  _  ||  |  |  |    \ /  \ |  | |    \
 |  |  |  | ||  |  ||  |  |  |  .  \\    /|  | |  .  \
 |__|  |____|__|__|__|__|  |__|__|\_| \___||____||__|\_|

 Password Cracker v1.0  -  Outil d'audit interne
"""

HASH_TYPE_MAP = {
    "md5":    HashType.MD5,
    "sha1":   HashType.SHA1,
    "sha224": HashType.SHA224,
    "sha256": HashType.SHA256,
    "sha384": HashType.SHA384,
    "sha512": HashType.SHA512,
    "ntlm":   HashType.NTLM,
    "bcrypt": HashType.BCRYPT,
}


def parse_args():
    p = argparse.ArgumentParser(
        description="Password Cracker - Audit de robustesse des mots de passe",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )

    target = p.add_mutually_exclusive_group(required=True)
    target.add_argument("-H", "--hash",  metavar="HASH",
                        help="Hash unique a cracker")
    target.add_argument("-f", "--file",  metavar="FICHIER",
                        help="Fichier contenant un hash par ligne")

    p.add_argument("-w", "--wordlist",   metavar="FICHIER",
                   help="Wordlist a utiliser (obligatoire sauf force brute)")
    p.add_argument("--type",            metavar="TYPE",
                   choices=list(HASH_TYPE_MAP.keys()),
                   help="Forcer le type de hash (auto-detecte si absent)")
    p.add_argument("--mode",            choices=["dict", "hybrid", "bruteforce"],
                   default="dict",
                   help="Mode d'attaque (defaut: dict)")
    p.add_argument("--hybrid-suffix",   type=int, default=999, metavar="N",
                   help="Suffixe max en mode hybrid (defaut: 999)")
    p.add_argument("--charset",         default=string.ascii_lowercase + string.digits,
                   metavar="CHARS",
                   help="Jeu de caracteres pour force brute")
    p.add_argument("--min",             type=int, default=4, metavar="N",
                   help="Longueur minimale pour force brute (defaut: 4)")
    p.add_argument("--max",             type=int, default=6, metavar="N",
                   help="Longueur maximale pour force brute (defaut: 6)")
    p.add_argument("-o", "--output",    default="rapport_crack.pdf",
                   help="Rapport PDF de sortie (defaut: rapport_crack.pdf)")
    p.add_argument("--no-report",       action="store_true",
                   help="Ne pas generer de rapport PDF")
    p.add_argument("--auditeur",        default="", metavar="NOM",
                   help="Nom de l'auditeur pour le rapport")
    p.add_argument("-v", "--verbose",   action="store_true",
                   help="Affichage detaille")

    return p.parse_args()


def load_hashes(path: str) -> list[str]:
    hashes = []
    # utf-8-sig supprime automatiquement le BOM si present
    with open(path, "r", encoding="utf-8-sig", errors="ignore") as f:
        for line in f:
            line = line.strip().lstrip("﻿")
            if line and not line.startswith("#"):
                hashes.append(line)
    return hashes


def print_progress(attempts: int, word: str):
    print(f"    {attempts:>10,}  |  dernier : {word[:40]}", end="\r")


def run(args):
    print(BANNER)

    # Collecter les hashes a traiter
    if args.hash:
        raw_hashes = [args.hash.strip()]
    else:
        raw_hashes = load_hashes(args.file)

    if not raw_hashes:
        print("[x] Aucun hash a traiter.")
        return 1

    print(f"[*] {len(raw_hashes)} hash(es) a analyser")

    # Identifier ou forcer le type
    pairs: list[tuple[str, HashType]] = []
    for h in raw_hashes:
        if args.type:
            ht = HASH_TYPE_MAP[args.type]
        else:
            ht = identify(h)
            if ht == HashType.UNKNOWN:
                print(f"[!] Type inconnu pour : {h[:30]}... — ignore")
                continue
        pairs.append((h, ht))
        if args.verbose:
            print(f"[+] {h[:30]}...  -> {ht.value}")

    if not pairs:
        print("[x] Aucun hash valide a traiter.")
        return 1

    # Parametres communs
    kwargs = dict(
        mode=args.mode,
        wordlist=args.wordlist or "",
        hybrid_suffix=args.hybrid_suffix,
        charset=args.charset,
        min_len=args.min,
        max_len=args.max,
        progress_cb=print_progress if args.verbose else None,
    )

    results = []
    for h, ht in pairs:
        print(f"\n[*] Attaque [{args.mode}] sur {ht.value} : {h[:40]}...")
        if args.wordlist:
            print(f"    Wordlist : {args.wordlist}")

        result = crack_one(h, ht, **kwargs)
        results.append(result)

        if args.verbose:
            print()  # nettoyer la ligne de progression

        if result.found:
            print(f"[!!!] MOT DE PASSE : {result.password}")
        else:
            print(f"[-]   Non trouve")
        print(f"      {result.attempts:,} tentatives | {result.duration:.1f}s | "
              f"{result.speed:,.0f} hash/s")

    # Résumé
    found = [r for r in results if r.found]
    print(f"\n{'='*55}")
    print(f"  RESUME  :  {len(found)}/{len(results)} mot(s) de passe trouve(s)")
    print(f"{'='*55}")
    if found:
        for r in found:
            print(f"  {r.hash_value[:32]}  ->  {r.password}")
    print()

    # Rapport PDF
    if not args.no_report:
        try:
            path = PDFReporter(args.output).generate(results, auditeur=args.auditeur)
            print(f"[+] Rapport PDF : {path}")
        except Exception as exc:
            print(f"[x] Erreur PDF : {exc}")

    return 0 if not found else 1


if __name__ == "__main__":
    sys.exit(run(parse_args()))