"""Moteur principal qui coordonne tous les analyseurs d'audit."""

from concurrent.futures import ThreadPoolExecutor
import socket
import ssl

from tls_audit.analyseurs import AnalyseurCertificat, AnalyseurHSTS, AnalyseurTLS
from tls_audit.ia_hameconnage import DetecteurHameconnage
from tls_audit.models import Domaine, ResultatAudit
from tls_audit.notation import CalculateurNote


class MoteurAudit:
    """Orchestre l'audit d'un domaine ou d'une liste de domaines."""

    def __init__(self, timeout: int = 5) -> None:
        self.timeout = int(timeout)
        self.analyseur_tls = AnalyseurTLS(self.timeout)
        self.analyseur_certificat = AnalyseurCertificat(self.timeout)
        self.analyseur_hsts = AnalyseurHSTS(self.timeout)
        self.calculateur_note = CalculateurNote()
        self.detecteur_hameconnage = DetecteurHameconnage()

    @staticmethod
    def noterErreur(domaine: str, message: str, port: int = 443) -> ResultatAudit:
        return ResultatAudit(domaine=domaine, port=port, noteGlobale="ERR", verdict="Non évalué", erreur=message)

    def auditerDomaine(self, d: Domaine) -> ResultatAudit:
        if not d.valider():
            return self.noterErreur(d.nom or "<vide>", "Domaine invalide.", port=d.port)

        try:
            with socket.create_connection((d.nom, d.port), timeout=d.timeout):
                pass
        except (socket.gaierror, socket.timeout, OSError) as exc:
            return self.noterErreur(d.nom, f"Connexion impossible ({exc}).", port=d.port)

        an_cert = self.analyseur_certificat if d.timeout == self.timeout else AnalyseurCertificat(d.timeout)
        an_tls = self.analyseur_tls if d.timeout == self.timeout else AnalyseurTLS(d.timeout)
        an_hsts = self.analyseur_hsts if d.timeout == self.timeout else AnalyseurHSTS(d.timeout)

        try:
            cert = an_cert.analyser(d.nom, d.port)
        except (ssl.SSLError, socket.timeout, OSError, ValueError) as exc:
            return self.noterErreur(d.nom, f"Erreur certificat : {exc}", port=d.port)

        tls = an_tls.analyser(d.nom, d.port)
        hsts = an_hsts.lireEntete(d.nom, d.port)
        note, score, raisons = self.calculateur_note.calculerDetail(tls, cert, hsts)

        verdict, proba, feats = self.detecteur_hameconnage.evaluer(d.nom, cert, tls, hsts)

        return ResultatAudit(
            domaine=d.nom,
            port=d.port,
            noteGlobale=note,
            verdict=verdict,
            tls=tls,
            certificat=cert,
            hsts=hsts,
            scoreNumerique=score,
            probabiliteHameconnage=proba,
            detailsNote=raisons,
            caracteristiquesIA=feats,
        )

    def auditerListe(self, domaines: list[Domaine], max_workers: int = 4) -> list[ResultatAudit]:
        if len(domaines) <= 1:
            return [self.auditerDomaine(d) for d in domaines]
        with ThreadPoolExecutor(max_workers=min(max_workers, len(domaines))) as pool:
            return list(pool.map(self.auditerDomaine, domaines))
