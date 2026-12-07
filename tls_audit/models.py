"""Modèles de données du projet (conformes au diagramme de classes)."""

from dataclasses import dataclass, field
from datetime import date, datetime
import ipaddress
import re


_LABEL_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")


@dataclass
class Domaine:
    """Représente un domaine cible à auditer."""

    nom: str
    port: int = 443
    timeout: int = 5

    def __post_init__(self) -> None:
        brut = (self.nom or "").strip()
        if "://" in brut:
            brut = brut.split("://", 1)[1]
        brut = brut.split("/", 1)[0].split("?", 1)[0]
        if ":" in brut and not brut.startswith("["):
            hote, p = brut.rsplit(":", 1)
            if p.isdigit() and self.port == 443:
                brut = hote
                self.port = int(p)
        self.nom = brut.strip(".").lower()

    def valider(self) -> bool:
        """Vérifie que le nom de domaine (ou IP) et le port sont valides."""
        if not self.nom or len(self.nom) > 253 or not (1 <= int(self.port) <= 65535):
            return False
        try:
            ipaddress.ip_address(self.nom)
            return True
        except ValueError:
            labels = self.nom.split(".")
            return len(labels) >= 2 and len(labels[-1]) >= 2 and all(_LABEL_RE.match(l) for l in labels)


@dataclass
class TLS:
    """Résultat de l'analyse TLS (versions et suites de chiffrement)."""

    versionsAcceptees: list[str] = field(default_factory=list)
    suitesAcceptees: list[str] = field(default_factory=list)
    suitesFaibles: list[str] = field(default_factory=list)

    def aDesFaiblesses(self) -> bool:
        obsoletes = {"TLSv1.0", "TLSv1.1", "SSLv3"}
        modernes = {"TLSv1.2", "TLSv1.3"}
        return bool(self.suitesFaibles) or any(v in obsoletes for v in self.versionsAcceptees) or not any(
            v in modernes for v in self.versionsAcceptees
        )


@dataclass
class Certificat:
    """Résultat de l'analyse du certificat X.509 et de sa chaîne."""

    emetteur: str = ""
    dateDebut: date | None = None
    dateExpiration: date | None = None
    joursRestants: int = 0
    nomsCouverts: list[str] = field(default_factory=list)
    chaineValide: bool = False
    sujet: str = ""
    organisationSujet: str = ""
    autoSigne: bool = False
    typeCle: str = "RSA"
    tailleCle: int = 0
    domaineCouvert: bool = False
    erreurChaine: str = ""

    def estValide(self) -> bool:
        aujourd_hui = date.today()
        return (
            self.chaineValide
            and self.domaineCouvert
            and self.dateDebut is not None
            and self.dateExpiration is not None
            and self.dateDebut <= aujourd_hui <= self.dateExpiration
            and self.joursRestants > 0
        )


@dataclass
class HSTS:
    """Résultat de l'inspection de l'en-tête HTTP Strict-Transport-Security."""

    present: bool = False
    maxAge: int = 0
    includeSubDomains: bool = False

    def estConforme(self) -> bool:
        return self.present and self.maxAge >= 31536000


@dataclass
class ResultatAudit:
    """Résultat complet d'un audit pour un domaine."""

    domaine: str
    noteGlobale: str = "F"
    verdict: str = "Inconnu"
    erreur: str = ""
    tls: TLS | None = None
    certificat: Certificat | None = None
    hsts: HSTS | None = None
    scoreNumerique: int = 0
    probabiliteHameconnage: float = 0.0
    detailsNote: list[str] = field(default_factory=list)
    dateAudit: str = field(default_factory=lambda: datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    port: int = 443
    caracteristiquesIA: dict[str, float | int] = field(default_factory=dict)

    @property
    def cibleAffichee(self) -> str:
        return f"{self.domaine}:{self.port}" if self.port != 443 else self.domaine

    def enErreur(self) -> bool:
        return bool(self.erreur)
