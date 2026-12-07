# Auditeur de Configuration TLS & Détection d'Hameçonnage

Outil d'audit TLS (versions 1.0–1.3 et suites de chiffrement), d'analyse de certificats X.509, de vérification HSTS et de détection de sites d'hameçonnage (**Gradient Boosting**), doté d'une interface Web **Flask**.

## Structure du projet

```text
├── app.py                     # Lancement de l'interface Web Flask
├── domaines_test.txt          # Liste de domaines de test (laboratoire)
├── requirements.txt           # Dépendances Python
├── data/
│   └── certificats_dataset.csv
├── models/
│   ├── gradient_boosting_phishing.joblib
│   └── metrics.json
└── tls_audit/
    ├── models.py              # Domaine, TLS, Certificat, HSTS, ResultatAudit
    ├── analyseurs.py          # AnalyseurTLS, AnalyseurCertificat, AnalyseurHSTS
    ├── notation.py            # CalculateurNote
    ├── ia_hameconnage.py      # DetecteurHameconnage (GradientBoostingClassifier)
    ├── moteur.py              # MoteurAudit
    ├── rapports.py            # Rapport, RapportHTML, RapportCSV
    ├── web.py                 # Interfacegraphique (Flask)
    ├── templates/
    │   ├── index.html         # Interface Web Flask (Jinja2)
    │   └── rapport.html       # Template du rapport HTML exporté
    └── static/
        └── style.css
```

## Installation

```bash
pip install -r requirements.txt
```

## Utilisation

### Interface Web Flask

```bash
python app.py
```

Ouvrir ensuite `http://127.0.0.1:5000`.
