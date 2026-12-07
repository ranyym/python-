"""Point d'entrée de l'interface Web Flask."""

from tls_audit.web import Interfacegraphique


if __name__ == "__main__":
    interface = Interfacegraphique(port=5000, timeout=5)
    print("Interface Web Flask démarrée sur http://127.0.0.1:5000")
    interface.demarrer(host="127.0.0.1", debug=False)
