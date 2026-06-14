"""
Rapport PDF en francais pour le Password Cracker.
"""

from datetime import datetime

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    HRFlowable, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle,
)

DARK    = colors.HexColor("#1C2833")
ACCENT  = colors.HexColor("#1A5276")
LIGHT   = colors.HexColor("#EBF5FB")
BORDER  = colors.HexColor("#AED6F1")
FOUND   = colors.HexColor("#C0392B")
OK      = colors.HexColor("#1ABC9C")
CODE_BG = colors.HexColor("#F0F0F0")

MODE_FR = {
    "dict":       "Attaque par dictionnaire",
    "hybrid":     "Attaque hybride (dictionnaire + variantes)",
    "bruteforce": "Force brute exhaustive",
}


class PDFReporter:
    def __init__(self, output_path: str = "rapport_crack.pdf"):
        self.output_path = output_path
        self._base = getSampleStyleSheet()

    def generate(self, results: list, auditeur: str = "") -> str:
        doc = SimpleDocTemplate(
            self.output_path, pagesize=A4,
            rightMargin=0.75*inch, leftMargin=0.75*inch,
            topMargin=inch, bottomMargin=inch,
        )
        s = self._styles()
        story = []

        # En-tete
        story += [
            Paragraph("Password Cracker", s["title"]),
            Paragraph("Rapport d'audit - Analyse de robustesse des mots de passe", s["sub"]),
            HRFlowable(width="100%", thickness=2, color=DARK),
            Spacer(1, 0.2*inch),
        ]

        # Informations generales
        found_count = sum(1 for r in results if r.found)
        total = len(results)
        info = [
            ["Date du rapport",       datetime.now().strftime("%d/%m/%Y a %H:%M:%S")],
            ["Hashes analyses",       str(total)],
            ["Mots de passe trouves", str(found_count)],
            ["Taux de reussite",      f"{found_count/total*100:.1f}%" if total else "0%"],
        ]
        if auditeur:
            info.append(["Auditeur", auditeur])
        story.append(self._info_table(info))
        story.append(Spacer(1, 0.25*inch))

        # Resume executif
        story.append(Paragraph("Resume executif", s["section"]))
        story.append(HRFlowable(width="100%", thickness=0.8, color=BORDER))
        story.append(Spacer(1, 0.08*inch))

        if found_count == 0:
            story.append(Paragraph(
                f"Aucun des {total} hashes n'a ete craque avec la methode et la wordlist utilisees. "
                "Cela ne garantit pas que les mots de passe sont forts — essayez avec une "
                "wordlist plus large ou un mode hybride/force brute.",
                s["body"],
            ))
        else:
            story.append(Paragraph(
                f"<b>{found_count} mot(s) de passe sur {total}</b> ont ete retrouves. "
                "Ces comptes utilisent des mots de passe trop simples et doivent etre "
                "reinitialises immediatement. Les mots de passe faibles exposent l'entreprise "
                "a des attaques par credential stuffing et par dictionnaire.",
                s["body"],
            ))

        story.append(Spacer(1, 0.25*inch))

        # Tableau recapitulatif
        story.append(Paragraph("Resultats par hash", s["section"]))
        story.append(HRFlowable(width="100%", thickness=0.8, color=BORDER))
        story.append(Spacer(1, 0.1*inch))

        recap = [["#", "Hash (tronque)", "Type", "Resultat", "Tentatives", "Duree"]]
        for i, r in enumerate(results, 1):
            short_hash = r.hash_value[:20] + "..." if len(r.hash_value) > 20 else r.hash_value
            resultat = f"TROUVE : {r.password}" if r.found else "Non trouve"
            recap.append([
                str(i),
                short_hash,
                r.hash_type.value,
                resultat,
                f"{r.attempts:,}",
                f"{r.duration:.1f}s",
            ])

        t = Table(recap, colWidths=[0.3*inch, 1.7*inch, 0.9*inch, 2.0*inch, 0.9*inch, 0.7*inch])
        ts = TableStyle([
            ("BACKGROUND",    (0, 0), (-1, 0), DARK),
            ("TEXTCOLOR",     (0, 0), (-1, 0), colors.white),
            ("FONTNAME",      (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTNAME",      (0, 1), (-1, -1), "Helvetica"),
            ("FONTSIZE",      (0, 0), (-1, -1), 8),
            ("PADDING",       (0, 0), (-1, -1), 5),
            ("GRID",          (0, 0), (-1, -1), 0.4, BORDER),
            ("ROWBACKGROUNDS",(0, 1), (-1, -1), [colors.white, LIGHT]),
            ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
        ])
        for i, r in enumerate(results, 1):
            if r.found:
                ts.add("TEXTCOLOR",  (3, i), (3, i), FOUND)
                ts.add("FONTNAME",   (3, i), (3, i), "Helvetica-Bold")
                ts.add("BACKGROUND", (3, i), (3, i), colors.HexColor("#FADBD8"))
        t.setStyle(ts)
        story.append(t)
        story.append(Spacer(1, 0.3*inch))

        # Detail par hash
        story.append(Paragraph("Detail des resultats", s["section"]))
        story.append(HRFlowable(width="100%", thickness=0.8, color=BORDER))
        story.append(Spacer(1, 0.1*inch))

        for i, r in enumerate(results, 1):
            c = FOUND if r.found else ACCENT
            titre_s = ParagraphStyle(
                f"H{i}", parent=self._base["Heading3"],
                fontSize=10, textColor=c, spaceBefore=10, spaceAfter=3,
            )
            label = "MOT DE PASSE TROUVE" if r.found else "Non craque"
            story.append(Paragraph(f"#{i} — {r.hash_type.value}  [{label}]", titre_s))

            code_s = ParagraphStyle("Code", parent=self._base["Code"],
                                    fontSize=8, fontName="Courier",
                                    backColor=CODE_BG, borderPad=4)
            story.append(Paragraph(r.hash_value, code_s))
            story.append(Spacer(1, 0.05*inch))

            detail = [
                ["Type de hash",  r.hash_type.value],
                ["Mode d'attaque", MODE_FR.get(r.mode, r.mode)],
                ["Tentatives",    f"{r.attempts:,}"],
                ["Duree",         f"{r.duration:.2f}s"],
                ["Vitesse",       f"{r.speed:,.0f} hash/s"],
                ["Resultat",      f"Mot de passe : {r.password}" if r.found else "Non trouve dans la wordlist"],
            ]
            dt = Table(detail, colWidths=[1.5*inch, 5.0*inch])
            dts = TableStyle([
                ("BACKGROUND", (0, 0), (0, -1), LIGHT),
                ("FONTNAME",   (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTNAME",   (1, 0), (1, -1), "Helvetica"),
                ("FONTSIZE",   (0, 0), (-1, -1), 9),
                ("PADDING",    (0, 0), (-1, -1), 5),
                ("GRID",       (0, 0), (-1, -1), 0.4, BORDER),
            ])
            if r.found:
                dts.add("BACKGROUND", (1, 5), (1, 5), colors.HexColor("#FADBD8"))
                dts.add("TEXTCOLOR",  (1, 5), (1, 5), FOUND)
                dts.add("FONTNAME",   (1, 5), (1, 5), "Helvetica-Bold")
            dt.setStyle(dts)
            story.append(dt)
            story.append(Spacer(1, 0.08*inch))
            story.append(HRFlowable(width="100%", thickness=0.3,
                                    color=colors.HexColor("#DDDDDD")))

        # Recommandations
        story.append(Spacer(1, 0.15*inch))
        story.append(Paragraph("Recommandations", s["section"]))
        story.append(HRFlowable(width="100%", thickness=0.8, color=BORDER))
        story.append(Spacer(1, 0.08*inch))

        recs = [
            ("1. Reinitialiser immediatement les mots de passe trouves",
             "Tout compte dont le mot de passe a ete retrouve doit etre reinitialise "
             "avant la fin de la journee. Verifier s'il est reutilise sur d'autres services."),
            ("2. Imposer une politique de mot de passe forte",
             "Minimum 12 caracteres, melange majuscules/minuscules/chiffres/symboles. "
             "Interdire les mots du dictionnaire et les variantes simples (password1, etc.)."),
            ("3. Activer l'authentification a deux facteurs (2FA)",
             "Meme si un mot de passe est compromis, le 2FA empeche la connexion sans "
             "le second facteur (SMS, TOTP, cle physique)."),
            ("4. Stocker les mots de passe avec bcrypt ou Argon2",
             "Ne jamais stocker en MD5 ou SHA sans salage. Utiliser bcrypt (cout >= 12) "
             "ou Argon2id qui resistenet aux attaques GPU massives."),
            ("5. Auditer regulierement les bases de donnees d'utilisateurs",
             "Exporter les hashes regulierement et les tester contre des wordlists mises "
             "a jour. Notifier les utilisateurs avec des mots de passe faibles."),
        ]
        body_s = s["body"]
        indent_s = ParagraphStyle("Ind", parent=body_s, leftIndent=16, spaceAfter=8)
        for titre, desc in recs:
            story.append(Paragraph(f"<b>{titre}</b>", body_s))
            story.append(Paragraph(desc, indent_s))

        # Pied de page
        story += [
            Spacer(1, 0.3*inch),
            HRFlowable(width="100%", thickness=1.5, color=DARK),
            Spacer(1, 0.08*inch),
            Paragraph(
                f"Rapport genere par Password Cracker - Audit de securite autorise uniquement - "
                f"{datetime.now().strftime('%d/%m/%Y a %H:%M:%S')}",
                s["footer"],
            ),
        ]

        doc.build(story)
        return self.output_path

    def _styles(self) -> dict:
        p = self._base
        return {
            "title":   ParagraphStyle("PT", parent=p["Title"],
                                      fontSize=22, textColor=DARK, spaceAfter=4),
            "sub":     ParagraphStyle("PS", parent=p["Normal"],
                                      fontSize=10, textColor=colors.HexColor("#555"),
                                      alignment=TA_CENTER, spaceAfter=14),
            "section": ParagraphStyle("PSec", parent=p["Heading2"],
                                      fontSize=12, textColor=DARK,
                                      spaceBefore=16, spaceAfter=5),
            "body":    ParagraphStyle("PB", parent=p["Normal"],
                                      fontSize=9, spaceAfter=5, leading=14),
            "footer":  ParagraphStyle("PF", parent=p["Normal"],
                                      fontSize=7, textColor=colors.HexColor("#999"),
                                      alignment=TA_CENTER),
        }

    def _info_table(self, data: list) -> Table:
        t = Table(data, colWidths=[1.8*inch, 4.8*inch])
        t.setStyle(TableStyle([
            ("BACKGROUND",    (0, 0), (0, -1), DARK),
            ("TEXTCOLOR",     (0, 0), (0, -1), colors.white),
            ("FONTNAME",      (0, 0), (0, -1), "Helvetica-Bold"),
            ("FONTNAME",      (1, 0), (1, -1), "Helvetica"),
            ("FONTSIZE",      (0, 0), (-1, -1), 9),
            ("PADDING",       (0, 0), (-1, -1), 6),
            ("GRID",          (0, 0), (-1, -1), 0.4, BORDER),
            ("ROWBACKGROUNDS",(0, 0), (-1, -1), [None, LIGHT]),
        ]))
        return t