"""Générateurs de rapports d'audit HTML et CSV (Objectif O4)."""

from abc import ABC, abstractmethod
import csv
from datetime import datetime
from pathlib import Path
from typing import Iterable

from jinja2 import Environment, FileSystemLoader, select_autoescape

from tls_audit.models import ResultatAudit


COULEURS_NOTES = {
    "A+": "#16a34a",
    "A": "#22c55e",
    "B": "#65a30d",
    "C": "#d97706",
    "D": "#ea580c",
    "F": "#dc2626",
    "ERR": "#64748b",
}

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"


class Rapport(ABC):
    """Classe abstraite commune aux générateurs de rapports."""

    def __init__(self, cheminSortie: str | Path) -> None:
        self.cheminSortie = str(cheminSortie)

    @staticmethod
    def _normaliser(resultat: ResultatAudit | Iterable[ResultatAudit]) -> list[ResultatAudit]:
        return [resultat] if isinstance(resultat, ResultatAudit) else list(resultat)

    @abstractmethod
    def generer(self, resultat: ResultatAudit | Iterable[ResultatAudit]) -> str:
        """Génère le fichier de rapport et retourne son chemin."""


class RapportCSV(Rapport):
    """Exporte les résultats d'audit au format CSV."""

    ENTETES = [
        "Domaine", "NoteGlobale", "Score", "VerdictIA", "ProbabiliteHameconnage",
        "VersionsTLS", "SuitesFaibles", "EmetteurCertificat", "Expiration",
        "JoursRestants", "ChaineValide", "HSTS_Present", "HSTS_MaxAge", "Erreur",
    ]

    def __init__(self, cheminSortie: str | Path, separateur: str = ";") -> None:
        super().__init__(cheminSortie)
        self.separateur = separateur

    def formaterLigne(self, x: ResultatAudit) -> list[str]:
        return [
            x.cibleAffichee,
            x.noteGlobale,
            str(x.scoreNumerique),
            x.verdict,
            f"{x.probabiliteHameconnage * 100:.1f}%",
            ", ".join(x.tls.versionsAcceptees) if x.tls else "",
            ", ".join(x.tls.suitesFaibles) if (x.tls and x.tls.suitesFaibles) else "Aucune",
            x.certificat.emetteur if x.certificat else "",
            str(x.certificat.dateExpiration) if (x.certificat and x.certificat.dateExpiration) else "",
            str(x.certificat.joursRestants) if x.certificat else "",
            "Oui" if (x.certificat and x.certificat.chaineValide) else "Non",
            "Oui" if (x.hsts and x.hsts.present) else "Non",
            str(x.hsts.maxAge) if x.hsts else "0",
            "",
        ]

    def formaterErreur(self, x: ResultatAudit) -> list[str]:
        return [x.cibleAffichee, "ERR", "0", "Non évalué", "", "", "", "", "", "", "", "", "", x.erreur]

    def generer(self, resultat: ResultatAudit | Iterable[ResultatAudit]) -> str:
        resultats = self._normaliser(resultat)
        cible = Path(self.cheminSortie)
        cible.parent.mkdir(parents=True, exist_ok=True)
        with cible.open("w", newline="", encoding="utf-8-sig") as f:
            writer = csv.writer(f, delimiter=self.separateur)
            writer.writerow(self.ENTETES)
            for r in resultats:
                writer.writerow(self.formaterErreur(r) if r.enErreur() else self.formaterLigne(r))
        return str(cible)


class RapportHTML(Rapport):
    """Génère un rapport HTML via le template Jinja2 rapport.html."""

    def __init__(self, cheminSortie: str | Path, couleursNotes: dict[str, str] | None = None) -> None:
        super().__init__(cheminSortie)
        self.couleursNotes = couleursNotes or dict(COULEURS_NOTES)

    def generer(self, resultat: ResultatAudit | Iterable[ResultatAudit]) -> str:
        resultats = self._normaliser(resultat)
        env = Environment(loader=FileSystemLoader(str(TEMPLATES_DIR)), autoescape=select_autoescape(["html"]))
        template = env.get_template("rapport.html")

        valides = [r for r in resultats if not r.enErreur()]
        score_moyen = round(sum(r.scoreNumerique for r in valides) / len(valides), 1) if valides else 0.0

        html = template.render(
            resultats=resultats,
            couleurs=self.couleursNotes,
            horodatage=datetime.now().strftime("%Y-%m-%d à %H:%M:%S"),
            nb_notes_a=sum(1 for r in resultats if r.noteGlobale in ("A+", "A")),
            nb_suspects=sum(1 for r in valides if "Suspect" in r.verdict),
            nb_erreurs=sum(1 for r in resultats if r.enErreur()),
            nb_tls13=sum(1 for r in valides if r.tls and "TLSv1.3" in r.tls.versionsAcceptees),
            nb_hsts_conformes=sum(1 for r in valides if r.hsts and r.hsts.estConforme()),
            score_moyen=score_moyen,
        )
        cible = Path(self.cheminSortie)
        cible.parent.mkdir(parents=True, exist_ok=True)
        cible.write_text(html, encoding="utf-8")
        return str(cible)
