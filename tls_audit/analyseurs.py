"""Analyseurs TLS, Certificat X.509 et HSTS (Objectifs O1, O2, O3)."""

from datetime import datetime, timezone
import re
import socket
import ssl
import warnings

import certifi
import requests
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
import urllib3

from tls_audit.models import Certificat, HSTS, TLS


SUITES_TESTEES = [
    # Suites faibles
    "RC4-SHA",
    "RC4-MD5",
    "DES-CBC3-SHA",
    "NULL-SHA",
    "AES128-SHA",
    "AES256-SHA",
    # Suites recommandées (AEAD + PFS)
    "ECDHE-ECDSA-AES128-GCM-SHA256",
    "ECDHE-ECDSA-AES256-GCM-SHA384",
    "ECDHE-RSA-AES128-GCM-SHA256",
    "ECDHE-RSA-AES256-GCM-SHA384",
    "ECDHE-RSA-CHACHA20-POLY1305",
    "ECDHE-ECDSA-CHACHA20-POLY1305",
]

MOTIFS_FAIBLES = ("RC4", "DES", "3DES", "MD5", "NULL", "EXP", "ADH")


def _est_suite_faible(suite: str) -> bool:
    s = suite.upper()
    if any(m in s for m in MOTIFS_FAIBLES):
        return True
    # SHA1 CBC ou absence d'échange de clés éphémère (ECDHE/DHE) sur TLS <= 1.2
    if not s.startswith("TLS_") and ("ECDHE" not in s and "DHE" not in s):
        return True
    return s.endswith("-SHA") and "GCM" not in s and "POLY1305" not in s


class AnalyseurTLS:
    """Teste les versions TLS (1.0 à 1.3) et les suites de chiffrement acceptées."""

    def __init__(self, timeout: int = 5) -> None:
        self.timeout = int(timeout)

    def _handshake(self, domaine: str, port: int, v_min: ssl.TLSVersion, v_max: ssl.TLSVersion, ciphers: str | None = None) -> str | None:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            ctx.set_ciphers(ciphers or "ALL:@SECLEVEL=0")
            ctx.minimum_version = v_min
            ctx.maximum_version = v_max
            with socket.create_connection((domaine, port), timeout=self.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=domaine) as ssock:
                    return ssock.cipher()[0] if ssock.cipher() else None
        except (ssl.SSLError, socket.timeout, OSError, ValueError):
            return None

    def testerVersions(self, domaine: str, port: int = 443) -> list[str]:
        versions = [
            ("TLSv1.0", ssl.TLSVersion.TLSv1),
            ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
            ("TLSv1.2", ssl.TLSVersion.TLSv1_2),
            ("TLSv1.3", ssl.TLSVersion.TLSv1_3),
        ]
        return [nom for nom, ver in versions if self._handshake(domaine, port, ver, ver) is not None]

    def testerSuites(self, domaine: str, port: int = 443, versions: list[str] | None = None) -> list[str]:
        acceptees: list[str] = []
        # Suite TLS 1.3 négociée
        if versions is None or "TLSv1.3" in versions:
            s13 = self._handshake(domaine, port, ssl.TLSVersion.TLSv1_3, ssl.TLSVersion.TLSv1_3)
            if s13:
                acceptees.append(s13)
        # Suites TLS 1.0 - 1.2
        if versions is None or any(v in versions for v in ("TLSv1.0", "TLSv1.1", "TLSv1.2")):
            for suite in SUITES_TESTEES:
                negociee = self._handshake(domaine, port, ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_2, f"{suite}:@SECLEVEL=0")
                if negociee and negociee not in acceptees:
                    acceptees.append(negociee)
        return acceptees

    def signalerFaibles(self, suites: list[str], versions: list[str]) -> list[str]:
        faibles = [s for s in suites if _est_suite_faible(s)]
        for v in versions:
            if v in {"TLSv1.0", "TLSv1.1"}:
                faibles.append(f"Protocole obsolète ({v})")
        return faibles

    def analyser(self, domaine: str, port: int = 443) -> TLS:
        versions = self.testerVersions(domaine, port)
        suites = self.testerSuites(domaine, port, versions=versions)
        faibles = self.signalerFaibles(suites, versions)
        return TLS(versionsAcceptees=versions, suitesAcceptees=suites, suitesFaibles=faibles)


class AnalyseurCertificat:
    """Extrait le certificat X.509 et vérifie la chaîne de confiance."""

    def __init__(self, timeout: int = 5) -> None:
        self.timeout = int(timeout)

    @staticmethod
    def _lire_nom(nom: x509.Name) -> str:
        org = nom.get_attributes_for_oid(x509.NameOID.ORGANIZATION_NAME)
        cn = nom.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        parts = [attr[0].value for attr in (org, cn) if attr]
        return " - ".join(parts) if parts else nom.rfc4514_string()

    @staticmethod
    def _couvre_domaine(domaine: str, sans: list[str]) -> bool:
        cible = domaine.lower().strip(".")
        for patron in sans:
            p = patron.lower().strip(".")
            if p == cible:
                return True
            if p.startswith("*.") and cible.endswith("." + p[2:]) and cible.count(".") == p[2:].count(".") + 1:
                return True
        return False

    def extraireCertificat(self, domaine: str, port: int = 443) -> dict:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            ctx.set_ciphers("ALL:@SECLEVEL=0")
            ctx.minimum_version = ssl.TLSVersion.TLSv1
        except (ssl.SSLError, ValueError):
            pass
        with socket.create_connection((domaine, port), timeout=self.timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=domaine) as ssock:
                der = ssock.getpeercert(binary_form=True)

        cert = x509.load_der_x509_certificate(der)
        debut = cert.not_valid_before_utc
        fin = cert.not_valid_after_utc
        jours = (fin - datetime.now(timezone.utc)).days

        try:
            sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            sans = [a.value for a in cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)]

        org = cert.subject.get_attributes_for_oid(x509.NameOID.ORGANIZATION_NAME)
        pub = cert.public_key()
        if isinstance(pub, ec.EllipticCurvePublicKey):
            type_cle, taille_cle = "EC", getattr(pub, "key_size", 0)
        elif isinstance(pub, dsa.DSAPublicKey):
            type_cle, taille_cle = "DSA", getattr(pub, "key_size", 0)
        elif isinstance(pub, ed25519.Ed25519PublicKey):
            type_cle, taille_cle = "Ed25519", 256
        elif isinstance(pub, ed448.Ed448PublicKey):
            type_cle, taille_cle = "Ed448", 456
        elif isinstance(pub, rsa.RSAPublicKey):
            type_cle, taille_cle = "RSA", getattr(pub, "key_size", 0)
        else:
            type_cle, taille_cle = type(pub).__name__, getattr(pub, "key_size", 0)

        return {
            "emetteur": self._lire_nom(cert.issuer),
            "sujet": self._lire_nom(cert.subject),
            "organisationSujet": org[0].value if org else "",
            "dateDebut": debut.date(),
            "dateExpiration": fin.date(),
            "joursRestants": jours,
            "nomsCouverts": sans,
            "autoSigne": cert.issuer == cert.subject,
            "typeCle": type_cle,
            "tailleCle": taille_cle,
            "domaineCouvert": self._couvre_domaine(domaine, sans),
        }

    def verifierChaine(self, domaine: str, port: int = 443) -> tuple[bool, str]:
        ctx = ssl.create_default_context(cafile=certifi.where())
        try:
            with socket.create_connection((domaine, port), timeout=self.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=domaine):
                    return True, ""
        except ssl.SSLCertVerificationError as exc:
            return False, str(exc.verify_message or exc)
        except (ssl.SSLError, socket.timeout, OSError) as exc:
            return False, str(exc)

    def analyser(self, domaine: str, port: int = 443) -> Certificat:
        infos = self.extraireCertificat(domaine, port)
        chaine_ok, err = self.verifierChaine(domaine, port)
        return Certificat(chaineValide=chaine_ok, erreurChaine=err, **infos)


class AnalyseurHSTS:
    """Vérifie la présence et le max-age de l'en-tête Strict-Transport-Security."""

    def __init__(self, timeout: int = 5) -> None:
        self.timeout = int(timeout)

    def lireEntete(self, domaine: str, port: int = 443) -> HSTS:
        url = f"https://{domaine}" if port == 443 else f"https://{domaine}:{port}"
        headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) TLSSentinel/1.0"}
        resp = None
        try:
            resp = requests.get(url, headers=headers, timeout=self.timeout, allow_redirects=True, stream=True)
        except requests.exceptions.SSLError:
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", urllib3.exceptions.InsecureRequestWarning)
                    resp = requests.get(url, headers=headers, timeout=self.timeout, allow_redirects=True, verify=False, stream=True)
            except requests.RequestException:
                return HSTS(present=False)
        except requests.RequestException:
            return HSTS(present=False)

        try:
            raw = resp.headers.get("Strict-Transport-Security", "")
            if not raw:
                for h in resp.history:
                    if "Strict-Transport-Security" in h.headers:
                        raw = h.headers["Strict-Transport-Security"]
                        break
        finally:
            resp.close()

        if not raw:
            return HSTS(present=False)

        m = re.search(r"max-age\s*=\s*(\d+)", raw, re.IGNORECASE)
        return HSTS(
            present=True,
            maxAge=int(m.group(1)) if m else 0,
            includeSubDomains="includesubdomains" in raw.lower(),
        )
