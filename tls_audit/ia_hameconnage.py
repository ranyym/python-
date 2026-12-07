"""Détecteur de sites d'hameçonnage via Gradient Boosting (composante IA)."""

from collections import Counter
import json
import math
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import train_test_split

from tls_audit.models import Certificat, HSTS, TLS


RACINE = Path(__file__).resolve().parent.parent
CHEMIN_DATASET = RACINE / "data" / "certificats_dataset.csv"
CHEMIN_MODELE = RACINE / "models" / "gradient_boosting_phishing.joblib"
CHEMIN_METRIQUES = RACINE / "models" / "metrics.json"

FEATURES = [
    "longueur_domaine",
    "nb_sous_domaines",
    "nb_tirets",
    "nb_chiffres",
    "entropie_domaine",
    "contient_mot_sensible",
    "tld_risque",
    "duree_validite_jours",
    "jours_restants",
    "nb_noms_couverts",
    "est_auto_signe",
    "chaine_valide",
    "emetteur_dv_gratuit",
    "organisation_presente",
    "hsts_present",
    "taille_cle_bits",
]

FEATURE_LABELS = {
    "longueur_domaine": "Longueur du domaine",
    "nb_sous_domaines": "Sous-domaines",
    "nb_tirets": "Nombre de tirets",
    "nb_chiffres": "Nombre de chiffres",
    "entropie_domaine": "Entropie de Shannon",
    "contient_mot_sensible": "Mot-clé sensible",
    "tld_risque": "TLD à risque",
    "duree_validite_jours": "Durée de validité (j)",
    "jours_restants": "Jours restants",
    "nb_noms_couverts": "Noms couverts (SAN)",
    "est_auto_signe": "Auto-signé",
    "chaine_valide": "Chaîne valide",
    "emetteur_dv_gratuit": "Émetteur DV gratuit",
    "organisation_presente": "Organisation (O) présente",
    "hsts_present": "En-tête HSTS présent",
    "taille_cle_bits": "Taille de clé (bits)",
}

MOTS_SENSIBLES = ("login", "signin", "verify", "secure", "update", "account", "bank", "paypal", "apple", "microsoft", "google", "amazon", "auth", "wallet", "support")
TLDS_RISQUE = {"tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "icu", "buzz", "info", "online", "site"}
EMETTEURS_DV = ("let's encrypt", "letsencrypt", "zerossl", "buypass", "google trust services", "cloudflare")


def _entropie(texte: str) -> float:
    if not texte:
        return 0.0
    n = len(texte)
    return round(-sum((c / n) * math.log2(c / n) for c in Counter(texte).values()), 4)


def generer_dataset_et_entrainer() -> GradientBoostingClassifier:
    """Crée le dataset de certificats et entraîne le classifieur Gradient Boosting."""
    rng = np.random.default_rng(42)
    lignes = []

    for label in (0, 1):
        for _ in range(600):
            if label == 0:  # Légitime
                longueur = int(np.clip(rng.normal(16, 6), 6, 36))
                sous_dom = int(rng.choice([0, 1, 2], p=[0.60, 0.34, 0.06]))
                tirets = int(rng.choice([0, 1, 2], p=[0.78, 0.17, 0.05]))
                chiffres = int(rng.choice([0, 1, 2], p=[0.85, 0.10, 0.05]))
                entropie = float(np.clip(rng.normal(3.2, 0.40), 2.1, 4.3))
                mot = int(rng.random() < 0.08)
                tld = int(rng.random() < 0.05)
                duree = int(rng.choice([90, 365, 397], p=[0.45, 0.40, 0.15]))
                restants = int(rng.integers(15, duree + 1))
                sans = int(rng.choice([1, 2, 3, 5, 10, 20], p=[0.20, 0.35, 0.20, 0.12, 0.08, 0.05]))
                auto_signe = int(rng.random() < 0.01)
                chaine = 1 - auto_signe
                dv = int(rng.random() < 0.50)
                org = 1 if (dv == 0 and rng.random() < 0.70) else 0
                hsts = int(rng.random() < 0.75)
                cle = int(rng.choice([256, 2048, 4096], p=[0.35, 0.55, 0.10]))
            else:  # Hameçonnage
                longueur = int(np.clip(rng.normal(29, 9), 13, 58))
                sous_dom = int(rng.choice([0, 1, 2, 3, 4], p=[0.14, 0.28, 0.33, 0.17, 0.08]))
                tirets = int(rng.choice([0, 1, 2, 3, 4], p=[0.16, 0.25, 0.32, 0.18, 0.09]))
                chiffres = int(rng.choice([0, 1, 2, 3, 5], p=[0.28, 0.25, 0.23, 0.16, 0.08]))
                entropie = float(np.clip(rng.normal(3.85, 0.45), 2.6, 4.9))
                mot = int(rng.random() < 0.82)
                tld = int(rng.random() < 0.62)
                duree = int(rng.choice([30, 60, 90, 365], p=[0.08, 0.07, 0.78, 0.07]))
                restants = int(rng.integers(1, min(duree, 89) + 1))
                sans = int(rng.choice([1, 2, 3], p=[0.50, 0.40, 0.10]))
                auto_signe = int(rng.random() < 0.16)
                chaine = 0 if (auto_signe or rng.random() < 0.15) else 1
                dv = 1 if (not auto_signe and rng.random() < 0.92) else 0
                org = int(rng.random() < 0.03)
                hsts = int(rng.random() < 0.15)
                cle = int(rng.choice([256, 1024, 2048], p=[0.20, 0.10, 0.70]))

            lignes.append({
                "longueur_domaine": longueur, "nb_sous_domaines": sous_dom, "nb_tirets": tirets,
                "nb_chiffres": chiffres, "entropie_domaine": round(entropie, 4),
                "contient_mot_sensible": mot, "tld_risque": tld, "duree_validite_jours": duree,
                "jours_restants": restants, "nb_noms_couverts": sans, "est_auto_signe": auto_signe,
                "chaine_valide": chaine, "emetteur_dv_gratuit": dv, "organisation_presente": org,
                "hsts_present": hsts, "taille_cle_bits": cle, "label": label,
            })

    df = pd.DataFrame(lignes).sample(frac=1.0, random_state=42).reset_index(drop=True)
    CHEMIN_DATASET.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(CHEMIN_DATASET, index=False)

    X_train, X_test, y_train, y_test = train_test_split(df[FEATURES], df["label"], test_size=0.2, random_state=42, stratify=df["label"])
    modele = GradientBoostingClassifier(n_estimators=150, learning_rate=0.08, max_depth=3, random_state=42)
    modele.fit(X_train, y_train)

    y_pred = modele.predict(X_test)
    y_proba = modele.predict_proba(X_test)[:, 1]
    importances = {
        feat: round(float(imp), 4)
        for feat, imp in sorted(zip(FEATURES, modele.feature_importances_), key=lambda x: x[1], reverse=True)
    }
    metriques = {
        "algorithme": "GradientBoostingClassifier",
        "nb_echantillons_total": int(len(df)),
        "nb_train": int(len(X_train)),
        "nb_test": int(len(X_test)),
        "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
        "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_test, y_pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_test, y_proba)), 4),
        "feature_importances": importances,
    }
    CHEMIN_MODELE.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(modele, CHEMIN_MODELE)
    CHEMIN_METRIQUES.write_text(json.dumps(metriques, indent=2), encoding="utf-8")
    return modele


def charger_metriques() -> dict:
    """Charge les métriques du modèle Gradient Boosting depuis metrics.json."""
    if not CHEMIN_METRIQUES.exists():
        generer_dataset_et_entrainer()
    try:
        return json.loads(CHEMIN_METRIQUES.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


class DetecteurHameconnage:
    """Classe un site comme Légitime ou Suspect via le modèle Gradient Boosting."""

    def __init__(self) -> None:
        self.caracteristiques: dict = {}
        self.derniere_probabilite: float = 0.0
        self.modele = joblib.load(CHEMIN_MODELE) if CHEMIN_MODELE.exists() else generer_dataset_et_entrainer()

    @staticmethod
    def _construire_caracteristiques(domaine: str, cert: Certificat, hsts: HSTS | None = None) -> dict:
        nom = (domaine or "").lower().strip(".")
        labels = [p for p in nom.split(".") if p]
        duree = max(0, (cert.dateExpiration - cert.dateDebut).days) if (cert.dateDebut and cert.dateExpiration) else 0
        return {
            "longueur_domaine": len(nom),
            "nb_sous_domaines": max(0, len(labels) - 2),
            "nb_tirets": nom.count("-"),
            "nb_chiffres": sum(c.isdigit() for c in nom),
            "entropie_domaine": _entropie(nom),
            "contient_mot_sensible": int(any(m in nom for m in MOTS_SENSIBLES)),
            "tld_risque": int((labels[-1] if labels else "") in TLDS_RISQUE),
            "duree_validite_jours": duree,
            "jours_restants": max(0, int(cert.joursRestants)),
            "nb_noms_couverts": len(cert.nomsCouverts),
            "est_auto_signe": int(cert.autoSigne),
            "chaine_valide": int(cert.chaineValide),
            "emetteur_dv_gratuit": int(any(e in cert.emetteur.lower() for e in EMETTEURS_DV)),
            "organisation_presente": int(bool(cert.organisationSujet)),
            "hsts_present": int(bool(hsts and hsts.present)),
            "taille_cle_bits": int(cert.tailleCle or 2048),
        }

    def extraireCaracteristiques(self, domaine: str, cert: Certificat, tls: TLS | None = None, hsts: HSTS | None = None) -> dict:
        self.caracteristiques = self._construire_caracteristiques(domaine, cert, hsts)
        return self.caracteristiques

    def _predire_proba(self, feats: dict) -> tuple[str, float]:
        df = pd.DataFrame([[feats[c] for c in FEATURES]], columns=FEATURES)
        proba = round(float(self.modele.predict_proba(df)[0][1]), 4)
        verdict = "Suspect (Hameçonnage)" if proba >= 0.5 else "Légitime"
        return verdict, proba

    def predire(self, caracteristiques: dict | None = None) -> str:
        feats = caracteristiques or self.caracteristiques
        verdict, proba = self._predire_proba(feats)
        self.derniere_probabilite = proba
        return verdict

    def evaluer(self, domaine: str, cert: Certificat, tls: TLS | None = None, hsts: HSTS | None = None) -> tuple[str, float, dict]:
        """Évaluation thread-safe retournant (verdict, probabilite, caracteristiques)."""
        feats = self._construire_caracteristiques(domaine, cert, hsts)
        verdict, proba = self._predire_proba(feats)
        return verdict, proba, feats
