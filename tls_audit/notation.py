"""Calculateur de note globale (A+ à F) pour chaque domaine audité."""

from tls_audit.models import Certificat, HSTS, TLS


ORDRE_NOTES = ["A+", "A", "B", "C", "D", "F"]


class CalculateurNote:
    """Attribue une note globale selon TLS, certificat et HSTS."""

    def __init__(self) -> None:
        self.bareme = {
            "A+": 95,
            "A": 85,
            "B": 70,
            "C": 55,
            "D": 40,
            "F": 0,
        }

    @staticmethod
    def _plafond(actuel: str | None, limite: str) -> str:
        if actuel is None:
            return limite
        return actuel if ORDRE_NOTES.index(actuel) > ORDRE_NOTES.index(limite) else limite

    def calculerDetail(self, tls: TLS, cert: Certificat, hsts: HSTS) -> tuple[str, int, list[str]]:
        score = 100
        raisons: list[str] = []
        plafond: str | None = None

        if not cert.chaineValide or cert.joursRestants <= 0:
            score -= 55
            plafond = "F"
            raisons.append("Certificat expiré ou chaîne non approuvée")
        elif not cert.domaineCouvert:
            score -= 40
            plafond = "D"
            raisons.append("Domaine non couvert par le certificat")
        elif cert.joursRestants < 15:
            score -= 10
            raisons.append(f"Expiration proche ({cert.joursRestants} jours)")

        versions = set(tls.versionsAcceptees)
        if not versions.intersection({"TLSv1.2", "TLSv1.3"}):
            score -= 50
            plafond = "F"
            raisons.append("Aucune version TLS moderne (1.2/1.3)")
        else:
            if "TLSv1.0" in versions or "TLSv1.1" in versions:
                score -= 30
                plafond = self._plafond(plafond, "C")
                raisons.append("Protocole obsolète accepté (TLS 1.0 / 1.1)")
            if "TLSv1.3" not in versions:
                score -= 5
                raisons.append("TLS 1.3 non supporté")

        suites_faibles = [s for s in tls.suitesFaibles if not s.startswith("Protocole obsolète")]
        if suites_faibles:
            score -= 20
            plafond = self._plafond(plafond, "C")
            raisons.append(f"{len(suites_faibles)} suite(s) de chiffrement faible(s)")

        if not hsts.present:
            score -= 10
            plafond = self._plafond(plafond, "A")
            raisons.append("En-tête HSTS absent")
        elif not hsts.estConforme():
            score -= 5
            plafond = self._plafond(plafond, "A")
            raisons.append(f"HSTS max-age insuffisant ({hsts.maxAge}s < 1 an)")

        score = max(0, min(100, score))
        note = next((lettre for lettre, seuil in self.bareme.items() if score >= seuil), "F")
        if plafond:
            note = self._plafond(note, plafond)

        if not raisons:
            raisons.append("Configuration conforme (TLS 1.3, chaîne valide, suites fortes, HSTS)")
        return note, score, raisons

    def calculerNote(self, tls: TLS, cert: Certificat, hsts: HSTS) -> str:
        note, _, _ = self.calculerDetail(tls, cert, hsts)
        return note
