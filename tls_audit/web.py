"""Interface Web Flask + Jinja2."""

from datetime import datetime
from pathlib import Path
import re
import uuid

from flask import Flask, render_template, request, send_file

from tls_audit.ia_hameconnage import FEATURE_LABELS, charger_metriques
from tls_audit.models import Domaine, ResultatAudit
from tls_audit.moteur import MoteurAudit
from tls_audit.rapports import RapportCSV, RapportHTML


RACINE = Path(__file__).resolve().parent.parent
DOSSIER_RAPPORTS = RACINE / "rapports"


def _calculer_kpis(resultats: list[ResultatAudit]) -> dict:
    """Calcule les indicateurs clés affichés dans le tableau de bord."""
    total = len(resultats)
    valides = [r for r in resultats if not r.enErreur()]
    score_moyen = round(sum(r.scoreNumerique for r in valides) / len(valides), 1) if valides else 0.0
    return {
        "total": total,
        "valides": len(valides),
        "erreurs": total - len(valides),
        "notes_a": sum(1 for r in valides if r.noteGlobale in ("A+", "A")),
        "suspects": sum(1 for r in valides if "Suspect" in r.verdict),
        "tls13": sum(1 for r in valides if r.tls and "TLSv1.3" in r.tls.versionsAcceptees),
        "hsts_ok": sum(1 for r in valides if r.hsts and r.hsts.estConforme()),
        "score_moyen": score_moyen,
    }


class Interfacegraphique:
    """Interface Web Flask pour auditer des domaines et exporter les rapports."""

    def __init__(self, port: int = 5000, timeout: int = 5) -> None:
        self.port = int(port)
        self.timeout = int(timeout)
        self.app = Flask(
            __name__,
            template_folder=str(Path(__file__).resolve().parent / "templates"),
            static_folder=str(Path(__file__).resolve().parent / "static"),
        )
        self.moteur = MoteurAudit(timeout=self.timeout)
        self.sessions: dict[str, list[ResultatAudit]] = {}

        self.app.add_url_rule("/", view_func=self.afficherFormulaire, methods=["GET"])
        self.app.add_url_rule("/audit", view_func=self.lancerAudit, methods=["POST"])
        self.app.add_url_rule("/rapport/<format_rapport>", view_func=self.telechargerRapport, methods=["GET"])

    def _rendre_page(
        self,
        *,
        resultats: list[ResultatAudit],
        session_id: str = "",
        onglet: str = "simple",
        liste_exemple: str = "",
        domaine_saisi: str = "",
        timeout_saisi: int | None = None,
        erreur: str = "",
    ):
        return render_template(
            "index.html",
            resultats=resultats,
            kpis=_calculer_kpis(resultats),
            session_id=session_id,
            onglet=onglet,
            liste_exemple=liste_exemple,
            domaine_saisi=domaine_saisi,
            timeout_saisi=timeout_saisi if timeout_saisi is not None else self.timeout,
            erreur=erreur,
            metriques_ia=charger_metriques(),
            feature_labels=FEATURE_LABELS,
        )

    def afficherFormulaire(self):
        """Affiche la page d'accueil avec le formulaire d'audit."""
        liste_exemple = ""
        onglet = "simple"
        if request.args.get("exemples") == "1":
            onglet = "liste"
            chemin_test = RACINE / "domaines_test.txt"
            if chemin_test.exists():
                liste_exemple = chemin_test.read_text(encoding="utf-8")
        return self._rendre_page(resultats=[], onglet=onglet, liste_exemple=liste_exemple)

    def _lire_timeout(self) -> int:
        brut = (request.form.get("timeout") or str(self.timeout)).strip()
        try:
            return max(1, min(30, int(brut)))
        except ValueError:
            return self.timeout

    @staticmethod
    def _decouper(texte: str) -> list[str]:
        noms: list[str] = []
        for ligne in texte.splitlines():
            ligne = ligne.split("#", 1)[0].strip()
            for item in re.split(r"[,;\s]+", ligne):
                if item.strip():
                    noms.append(item.strip())
        return noms

    def saisirDomaine(self) -> list[Domaine]:
        """Récupère les domaines saisis (champ unique, zone texte ou fichier téléversé)."""
        entrees: list[str] = []
        timeout_val = self._lire_timeout()

        domaine_simple = request.form.get("domaine", "").strip()
        if domaine_simple:
            entrees.append(domaine_simple)

        liste_texte = request.form.get("liste_domaines", "").strip()
        if liste_texte:
            entrees.extend(self._decouper(liste_texte))

        fichier = request.files.get("fichier_domaines")
        if fichier and fichier.filename:
            contenu = fichier.read().decode("utf-8", errors="ignore")
            entrees.extend(self._decouper(contenu))

        domaines: list[Domaine] = []
        vus: set[str] = set()
        for brut in entrees:
            dom = Domaine(nom=brut, timeout=timeout_val)
            cle = f"{dom.nom}:{dom.port}"
            if cle not in vus:
                vus.add(cle)
                domaines.append(dom)
        return domaines

    def lancerAudit(self):
        """Exécute l'audit via MoteurAudit et affiche les résultats."""
        timeout_val = self._lire_timeout()
        domaines = self.saisirDomaine()
        domaine_simple = request.form.get("domaine", "").strip()
        liste_texte = request.form.get("liste_domaines", "")
        fichier = request.files.get("fichier_domaines")
        onglet = "liste" if (liste_texte.strip() or (fichier and fichier.filename)) else "simple"

        if not domaines:
            return (
                self._rendre_page(
                    resultats=[],
                    onglet=onglet,
                    liste_exemple=liste_texte,
                    domaine_saisi=domaine_simple,
                    timeout_saisi=timeout_val,
                    erreur="Veuillez saisir au moins un domaine valide ou téléverser un fichier.",
                ),
                400,
            )

        resultats = self.moteur.auditerListe(domaines)
        session_id = uuid.uuid4().hex[:10]
        self.sessions[session_id] = resultats

        return self._rendre_page(
            resultats=resultats,
            session_id=session_id,
            onglet=onglet,
            liste_exemple=liste_texte,
            domaine_saisi=domaine_simple,
            timeout_saisi=timeout_val,
        )

    def telechargerRapport(self, format_rapport: str):
        """Génère, prévisualise ou télécharge le rapport HTML ou CSV de la session."""
        fmt = format_rapport.lower().strip()
        if fmt not in {"html", "csv"}:
            return "Format non supporté (html ou csv uniquement).", 400

        sid = request.args.get("session_id", "").strip()
        resultats = self.sessions.get(sid)
        if not resultats:
            return "Aucun résultat d'audit trouvé pour cette session.", 404

        horodatage = datetime.now().strftime("%Y%m%d_%H%M%S")
        chemin = DOSSIER_RAPPORTS / f"rapport_tls_{horodatage}.{fmt}"
        rapport = RapportHTML(chemin) if fmt == "html" else RapportCSV(chemin)
        fichier = Path(rapport.generer(resultats)).resolve()

        apercu = request.args.get("apercu") == "1" and fmt == "html"
        return send_file(fichier, as_attachment=not apercu, download_name=fichier.name)

    def demarrer(self, host: str = "127.0.0.1", debug: bool = False) -> None:
        self.app.run(host=host, port=self.port, debug=debug)
