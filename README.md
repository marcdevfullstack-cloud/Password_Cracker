# Password Cracker — Audit de Robustesse des Mots de Passe

Outil interne pour tester la solidite des mots de passe stockes en base de donnees lors d'un audit de securite. Supporte MD5, SHA-1, SHA-256, SHA-512, NTLM et bcrypt.

> **Usage exclusivement autorise sur les bases de donnees et systemes de votre entreprise.**

---

## Ce que l'outil fait

Lors d'un audit, vous exportez les hashes de mots de passe depuis une base de donnees (MySQL, PostgreSQL, Active Directory...). Cet outil teste si ces hashes correspondent a des mots de passe connus, faibles ou previsibles.

**Trois modes d'attaque :**

| Mode | Principe | Cas d'usage |
|---|---|---|
| `dict` | Teste chaque mot d'une wordlist | Mots de passe courants (password, admin123...) |
| `hybrid` | Wordlist + variantes numeriques (password1, password2024...) | Mots de passe legerement modifies |
| `bruteforce` | Genere toutes les combinaisons possibles | PIN codes, mots courts, jeux de caracteres limites |

**Algorithmes supportes :**

| Hash | Longueur | Exemple |
|---|---|---|
| MD5 | 32 caracteres | `5f4dcc3b5aa765d61d8327deb882cf99` |
| SHA-1 | 40 caracteres | `5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8` |
| SHA-224 | 56 caracteres | — |
| SHA-256 | 64 caracteres | `5e884898da28047151d0e56f8dc629...` |
| SHA-384 | 96 caracteres | — |
| SHA-512 | 128 caracteres | — |
| NTLM | 32 caracteres | (Windows Active Directory) |
| bcrypt | Commence par `$2b$` | `$2b$12$...` |

---

## Installation

```bash
# Depuis le dossier Password_Cracker/
pip install -r requirements.txt
```

---

## Utilisation

### Syntaxe generale

```bash
python main.py -H <hash>         [options]   # un seul hash
python main.py -f <fichier.txt>  [options]   # plusieurs hashes
```

### Toutes les options

```
Source (obligatoire, choisir une) :
  -H HASH          Hash unique a cracker
  -f FICHIER       Fichier texte avec un hash par ligne

Attaque :
  -w WORDLIST      Fichier wordlist (obligatoire en mode dict/hybrid)
  --type TYPE      Forcer le type : md5 sha1 sha224 sha256 sha384 sha512 ntlm bcrypt
                   (auto-detecte si absent)
  --mode MODE      dict | hybrid | bruteforce  (defaut : dict)
  --hybrid-suffix N  Suffixe max en mode hybrid (defaut : 999)
  --charset CHARS  Jeu de caracteres pour force brute
  --min N          Longueur minimale pour force brute (defaut : 4)
  --max N          Longueur maximale pour force brute (defaut : 6)

Sortie :
  -o FICHIER       Rapport PDF (defaut : rapport_crack.pdf)
  --no-report      Ne pas generer de rapport PDF
  --auditeur NOM   Nom de l'auditeur pour le rapport
  -v, --verbose    Affichage detaille avec progression
```

---

## Guide par cas d'usage

### Cas 1 — Cracker un hash inconnu (type auto-detecte)

```bash
python main.py -H 5f4dcc3b5aa765d61d8327deb882cf99 -w wordlists/common.txt
```

L'outil detecte automatiquement MD5 (32 caracteres) et teste la wordlist.

**Resultat :**
```
[!!!] MOT DE PASSE : password
      4 tentatives | 0.0s | 23,730 hash/s
```

---

### Cas 2 — Auditer une liste de hashes exportes depuis une BDD

Exportez les hashes depuis votre base de donnees, un par ligne :

```bash
# MySQL : extraire les mots de passe utilisateurs
SELECT username, password FROM users;
# -> copier les hashes dans un fichier hashes_users.txt
```

```bash
python main.py -f hashes_users.txt -w wordlists/common.txt --auditeur "Jean Dupont"
```

Avec une grosse wordlist (rockyou.txt) :

```bash
python main.py -f hashes_users.txt -w rockyou.txt --type sha256 -v
```

---

### Cas 3 — Mode hybride pour les variantes communes

Beaucoup d'utilisateurs prennent un mot simple et ajoutent un chiffre.
Le mode hybride teste automatiquement : `password`, `password1`, `password2`, ..., `password999`, `1password`, etc.

```bash
python main.py -f hashes_users.txt -w wordlists/common.txt --mode hybrid
```

---

### Cas 4 — Cracker des hashes NTLM (Active Directory Windows)

```bash
# Extraire les hashes NTLM avec secretsdump (sur un DC en audit autorise)
# secretsdump.py -just-dc DOMAINE/admin@IP

python main.py -f ntlm_hashes.txt -w rockyou.txt --type ntlm --auditeur "Marie Martin"
```

---

### Cas 5 — Tester des hashes bcrypt

bcrypt est lent par conception (~100 mots/seconde au lieu de 500 000).
Utilisez une wordlist courte et ciblee.

```bash
python main.py -H '$2b$12$...' -w wordlists/common.txt --type bcrypt
```

---

### Cas 6 — Force brute sur un PIN ou code court

```bash
# PIN numerique 4 a 6 chiffres
python main.py -H <hash> --mode bruteforce --charset 0123456789 --min 4 --max 6

# Mots de 3 lettres minuscules
python main.py -H <hash> --mode bruteforce --charset abcdefghijklmnopqrstuvwxyz --min 3 --max 5

# Alphanumerique jusqu'a 5 caracteres
python main.py -H <hash> --mode bruteforce --min 3 --max 5
```

> **Attention :** la force brute est exponentielle. `--max 8` sur un charset complet
> peut prendre plusieurs jours. Toujours commencer par `--max 4` ou `--max 5`.

---

### Cas 7 — Rapport signe avec nom de l'auditeur

```bash
python main.py -f hashes_audit.txt -w rockyou.txt \
  --auditeur "Jean Dupont" \
  -o "rapport_audit_passwords_14062026.pdf"
```

---

## Vitesses de traitement

Sur CPU standard (sans GPU) :

| Algorithme | Vitesse approx. |
|---|---|
| MD5 | ~500 000 hash/s |
| SHA-1 | ~400 000 hash/s |
| SHA-256 | ~300 000 hash/s |
| SHA-512 | ~200 000 hash/s |
| NTLM | ~500 000 hash/s |
| bcrypt (cout 12) | ~100 hash/s |

| Wordlist | Temps MD5 | Temps bcrypt |
|---|---|---|
| `common.txt` (600 mots) | < 1 seconde | ~6 secondes |
| 100 000 mots | ~0.2 seconde | ~17 minutes |
| `rockyou.txt` (14 millions) | ~28 secondes | ~39 heures |

> Pour bcrypt sur de grandes wordlists, utilisez **hashcat avec GPU** qui est
> 10 a 100x plus rapide que Python.

---

## Wordlists recommandees

| Wordlist | Mots | Ou la trouver |
|---|---|---|
| `wordlists/common.txt` | 600 | Incluse dans l'outil |
| SecLists passwords | 10M+ | github.com/danielmiessler/SecLists |
| rockyou.txt | 14M | Kali Linux `/usr/share/wordlists/` |
| Have I Been Pwned | 500M+ | haveibeenpwned.com/Passwords |

---

## Comment obtenir les hashes a auditer

### Depuis MySQL / MariaDB

```sql
SELECT user, authentication_string FROM mysql.user;
SELECT username, password FROM votre_table_users;
```

### Depuis PostgreSQL

```sql
SELECT usename, passwd FROM pg_shadow;
```

### Depuis un fichier /etc/shadow (Linux)

```bash
# Sur le serveur (necessitent les droits root)
sudo cat /etc/shadow | cut -d: -f2 > shadow_hashes.txt
```

### Depuis Active Directory (Windows)

```bash
# Avec impacket (audit autorise sur votre domaine)
secretsdump.py -just-dc DOMAINE/Administrateur@IP_DC
```

---

## Lire le rapport PDF

Le rapport PDF contient :
1. **Resume executif** : nombre de hashes craques, taux de reussite
2. **Tableau recapitulatif** : tous les hashes avec leur resultat en un coup d'oeil
3. **Detail par hash** : type, mode, tentatives, duree, mot de passe trouve
4. **Recommandations** : actions correctives a transmettre aux developpeurs

---

## Structure du projet

```
Password_Cracker/
  main.py          Point d'entree CLI
  hasher.py        Identification et calcul des hashes (MD5/SHA/NTLM/bcrypt)
  cracker.py       Moteur d'attaque (dict, hybrid, bruteforce)
  reporter.py      Generation du rapport PDF en francais
  requirements.txt Dependances Python (reportlab, bcrypt)
  wordlists/
    common.txt     600 mots de passe les plus courants
```

---

## Bonnes pratiques pour les auditeurs

1. **Autorisation ecrite obligatoire** avant d'exporter ou de tester des hashes.
2. **Ne jamais stocker les resultats** dans des fichiers non chiffres — utiliser uniquement le rapport PDF.
3. **Notifier les utilisateurs concernes** via le responsable IT, sans divulguer le mot de passe en clair.
4. **Supprimer les fichiers de hashes** apres l'audit — ce sont des donnees sensibles.
5. **Recommander bcrypt ou Argon2** aux developpeurs pour tout nouveau stockage de mot de passe.
6. **Tester regulierement** — faire tourner cet outil apres chaque migration de base de donnees.