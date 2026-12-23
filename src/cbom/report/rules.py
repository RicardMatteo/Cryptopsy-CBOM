"""The judgements of the report: one rule, one level, one action, at least one published source."""
from dataclasses import dataclass
from enum import StrEnum

RULES_VERSION = "2026-12-23.2"


class Level(StrEnum):
    HIGH = "Élevé"
    MEDIUM = "Moyen"
    INFO = "Information"


@dataclass(frozen=True)
class Source:
    label: str
    reference: str  # the rule or section inside the document
    url: str


@dataclass(frozen=True)
class Rule:
    id: str
    level: Level
    title: str
    why: str
    action: str
    sources: tuple[Source, ...]


def _anssi_tls(reference: str) -> Source:
    return Source("ANSSI, Recommandations de sécurité relatives à TLS, v1.2 (26/03/2020)", reference,
                  "https://messervices.cyber.gouv.fr/documents-guides/"
                  "anssi-guide-recommandations_de_securite_relatives_a_tls-v1.2.pdf")


def _anssi_crypto(reference: str) -> Source:
    return Source("ANSSI-PG-083, Règles et recommandations concernant le choix et le dimensionnement "
                  "des mécanismes cryptographiques, v3.00 (20/03/2026)", reference,
                  "https://messervices.cyber.gouv.fr/documents-guides/anssi-guide-mecanismes-crypto-3.00.pdf")


def _anssi_ssh(reference: str) -> Source:
    return Source("ANSSI DAT-NT-007, Recommandations pour un usage sécurisé d'(Open)SSH, v1.3 (17/08/2015)",
                  reference, "https://messervices.cyber.gouv.fr/documents-guides/NT_OpenSSH.pdf")


def _anssi_pq_ssh(reference: str) -> Source:
    return Source("ANSSI-FT-116, Transition post-quantique de SSHv2, v1.0 (02/02/2026)", reference,
                  "https://messervices.cyber.gouv.fr/documents-guides/transition_post_quantique_ssh_v2.pdf")


def _rfc(number: int, reference: str) -> Source:
    return Source(f"RFC {number}", reference, f"https://www.rfc-editor.org/rfc/rfc{number}")


_NIST_52 = Source("NIST SP 800-52r2", "§3.1",
                  "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-52r2.pdf")
_FIPS_203 = Source("NIST FIPS 203", "ML-KEM", "https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf")

# Display order: by level, then as listed.
RULES: tuple[Rule, ...] = (
    Rule("tls-ssl", Level.HIGH, "SSL 2.0 ou SSL 3.0 encore accepté",
         "Ces versions ont des failles connues qui permettent à un attaquant placé sur le réseau de lire "
         "ou de modifier les échanges. Elles sont à proscrire, même pour d'anciens clients.",
         "Désactivez SSL 2.0 et SSL 3.0 sur les services listés.",
         (_anssi_tls("R4"), _NIST_52)),
    Rule("tls-cipher-weak", Level.HIGH, "Chiffrement TLS faible ou absent",
         "Le service accepte des suites sans chiffrement, à clé trop courte, fondées sur RC4 ou sur des blocs de "
         "64 bits (DES, triple DES, RC2, IDEA). Les échanges protégés par ces suites peuvent être lus en tout ou "
         "partie, plus ou moins facilement selon la suite.",
         "Retirez les suites listées et ne gardez que des suites AES-GCM ou ChaCha20-Poly1305.",
         (_anssi_tls("R9"), _anssi_crypto("RègleTailleBlocSym et RègleTailleCléSym"), _rfc(9325, "§4.1"),
          _rfc(7465, "§2 (RC4)"))),
    Rule("tls-anon", Level.HIGH, "Suites TLS sans authentification du serveur",
         "Avec ces suites, le serveur ne prouve pas son identité. Un attaquant placé sur le réseau peut se faire "
         "passer pour lui, puis lire et modifier les échanges des clients qui les acceptent.",
         "Retirez les suites listées (notées ADH, AECDH ou aNULL dans la configuration OpenSSL).",
         (_anssi_tls("R5"), _rfc(5246, "§F.1.1.1"))),
    Rule("tls-dh-weak", Level.HIGH, "Paramètres Diffie-Hellman de moins de 2048 bits",
         "Le service utilise des paramètres Diffie-Hellman trop courts pour l'échange de clés. L'attaque Logjam a "
         "cassé des groupes de 512 bits et conduit à déconseiller ceux de 1024 bits.",
         "Retirez les suites DHE au profit de suites ECDHE ou, à défaut, configurez un groupe d'au moins 3072 bits "
         "(ffdhe3072).",
         (_anssi_tls("R7–"), _anssi_crypto("RègleLogDiscretGFp.1"), _rfc(9325, "§4.5"))),
    Rule("mail-no-starttls", Level.HIGH, "Serveur de messagerie sans chiffrement",
         "Le serveur SMTP ne propose pas STARTTLS. Les courriels qu'il reçoit circulent en clair et peuvent être lus "
         "ou modifiés sur le trajet.",
         "Installez un certificat et activez STARTTLS sur le serveur listé.",
         (_rfc(3207, "§1 et §3"),)),
    Rule("spf-all", Level.HIGH, "SPF qui autorise tous les serveurs",
         "L'enregistrement SPF se termine par « +all » : n'importe quel serveur peut envoyer des courriels au nom du "
         "domaine et passer la vérification SPF, donc aussi DMARC quand il s'appuie sur elle.",
         "Listez les serveurs d'envoi légitimes, puis terminez l'enregistrement par « ~all » ou « -all ».",
         (_rfc(7208, "§5.1 et annexe A.1"),)),
    Rule("cert-expired", Level.HIGH, "Certificat expiré",
         "La date de fin de validité était dépassée au moment du scan. Les navigateurs et les applications "
         "qui vérifient le certificat refusent la connexion ou affichent une alerte.",
         "Renouvelez le certificat, installez-le sur chaque service listé, puis automatisez le renouvellement.",
         (_rfc(5280, "§4.1.2.5"),)),
    Rule("rsa-short", Level.HIGH, "Clé RSA de moins de 2048 bits",
         "Une clé trop courte peut être retrouvée par calcul. Un attaquant pourrait alors se faire passer pour "
         "le service, signer des courriels en votre nom ou falsifier des réponses DNS, selon l'usage de la clé.",
         "Remplacez la clé par une clé RSA d'au moins 3072 bits ou, si l'usage le permet, par une clé à courbe "
         "elliptique de 256 bits ; pour DKIM, 2048 bits au minimum.",
         (_anssi_crypto("RègleFactorisation.1"), _anssi_tls("R26"), _anssi_ssh("R8"), _rfc(8301, "§3.2 (DKIM)"))),
    Rule("ssh-v1", Level.HIGH, "Protocole SSH 1 encore accepté",
         "Le serveur annonce une version 1.x du protocole (« 1.99 » signifie que la version 1 est encore acceptée). "
         "SSH 1 a des failles de conception connues et n'est plus un protocole sûr.",
         "Désactivez SSH 1 avec « Protocol 2 » dans sshd_config (inutile sur OpenSSH récent, qui ne le gère plus).",
         (_anssi_ssh("R1"), _rfc(4253, "§5"))),
    Rule("ssh-kex-weak", Level.HIGH, "Échange de clés SSH trop faible",
         "Le serveur annonce un échange de clés fondé sur un module de 1024 bits, que le calcul permet de casser, "
         "et un client qui propose le même algorithme l'obtient. Le trafic enregistré pourrait alors être déchiffré.",
         "Retirez ces méthodes de la directive KexAlgorithms et gardez des échanges modernes, par exemple "
         "curve25519-sha256 ou diffie-hellman-group16-sha512.",
         (_rfc(9142, "§3.4 et §4"), _anssi_crypto("RègleLogDiscretGFp.1"))),
    Rule("ssh-cipher-weak", Level.HIGH, "Chiffrement SSH faible",
         "Le serveur annonce un chiffrement à flux cassé, à blocs de 64 bits, ou aucun chiffrement, et un client qui "
         "le propose l'obtient. Les échanges protégés par ce chiffrement peuvent être lus ou altérés.",
         "Retirez ces chiffrements de la directive Ciphers et gardez chacha20-poly1305, AES-GCM ou AES en mode CTR.",
         (_rfc(8758, "§1"), _anssi_crypto("RègleTailleBlocSym"), _rfc(4253, "§6.3"))),
    Rule("ssh-dss", Level.HIGH, "Clé d'hôte DSA",
         "Le serveur annonce l'algorithme ssh-dss ou présente une clé DSA ; DSA est limité à 1024 bits dans SSH et "
         "n'est plus considéré comme sûr. Un attaquant pourrait se faire passer pour le serveur.",
         "Retirez ssh-dss de la directive HostKeyAlgorithms, supprimez la clé DSA du serveur et utilisez une "
         "clé Ed25519 ou RSA d'au moins 3072 bits.",
         (_anssi_ssh("R7"), _rfc(8332, "§1"))),
    Rule("cert-weak-hash", Level.HIGH, "Certificat signé avec SHA-1 ou MD5",
         "Des collisions ont été réalisées en pratique sur ces deux fonctions de hachage. Un attaquant pourrait "
         "s'en servir pour fabriquer un faux certificat portant une signature valable.",
         "Demandez un nouveau certificat signé avec SHA-256 ou plus, et remplacez aussi les certificats "
         "intermédiaires concernés.",
         (_anssi_tls("R24"), _anssi_crypto("RègleHachage.1 et RègleHachage.2"))),
    Rule("cert-weak-key", Level.HIGH, "Clé de certificat DSA ou courbe elliptique trop courte",
         "DSA ne fait pas partie des méthodes d'authentification admises par l'ANSSI pour TLS, et une courbe "
         "elliptique de moins de 250 bits est sous son minimum. Un attaquant qui retrouve la clé peut se faire "
         "passer pour le service.",
         "Demandez un nouveau certificat avec une clé sur secp256r1 ou secp384r1, ou une clé RSA d'au moins "
         "3072 bits.",
         (_anssi_tls("R8 et R26"), _anssi_crypto("RègleCourbeElliptiqueGFp.1"))),
    Rule("cert-untrusted", Level.MEDIUM, "Certificat non reconnu par les clients",
         "Le certificat est auto-signé, ou la chaîne envoyée ne mène à aucune autorité publique reconnue, par exemple "
         "parce qu'un certificat intermédiaire manque. Les clients refusent la connexion ou affichent une alerte, "
         "sauf si votre autorité interne y est installée.",
         "Installez la chaîne complète d'une autorité reconnue ; si le service est réservé à des postes qui "
         "connaissent votre autorité interne, vérifiez qu'il doit être exposé.",
         (_anssi_tls("R34"), _rfc(5280, "§6.1"))),
    Rule("cert-name", Level.MEDIUM, "Certificat établi pour un autre nom",
         "Le nom du service ne figure pas parmi les noms du certificat (extension Subject Alternative Name). Les "
         "clients qui vérifient ce nom refusent la connexion ou affichent une alerte.",
         "Demandez un certificat qui contient ce nom ou, si le nom n'est plus utilisé, retirez-le du DNS.",
         (_anssi_tls("R29"), _rfc(9525, "§6.3 et §6.6"))),
    Rule("tls-old", Level.MEDIUM, "TLS 1.0 ou TLS 1.1 encore accepté",
         "Ces versions reposent sur des fonctions cryptographiques dépassées (MD5 et SHA-1). Les garder expose "
         "les clients anciens ou mal configurés à une connexion moins bien protégée.",
         "Désactivez TLS 1.0 et TLS 1.1 après avoir vérifié dans les journaux qu'aucun client utile n'en dépend.",
         (_anssi_tls("R4"),)),
    Rule("ssh-cipher-cbc", Level.MEDIUM, "Chiffrement SSH en mode CBC",
         "Le serveur annonce un chiffrement AES en mode CBC, et un client qui le propose l'obtient. "
         "L'ANSSI exige le mode CTR, car le mode CBC permet dans certains cas de retrouver du texte clair.",
         "Retirez les chiffrements en mode CBC de la directive Ciphers et gardez AES-GCM, chacha20-poly1305 "
         "ou AES en mode CTR.",
         (_anssi_ssh("R15"), _rfc(4253, "§6.3"))),
    Rule("ssh-sha1-kex", Level.MEDIUM, "Échange de clés SSH fondé sur SHA-1",
         "Le serveur annonce un échange de clés qui utilise SHA-1, et un client qui le propose l'obtient. "
         "SHA-1 est une fonction de hachage dépassée, à abandonner.",
         "Retirez ces méthodes de la directive KexAlgorithms et gardez des échanges en SHA-256 ou plus, "
         "par exemple curve25519-sha256.",
         (_rfc(9142, "§3.2.1 et §3.4"), _anssi_crypto("RègleHachage.1 et RègleHachage.2"))),
    Rule("ssh-sha1-hostkey", Level.MEDIUM, "Signatures de clé d'hôte SSH en SHA-1 (ssh-rsa)",
         "Le serveur annonce l'algorithme ssh-rsa, dont les signatures utilisent SHA-1, et un client qui le propose "
         "l'obtient. SHA-1 est une fonction de hachage dépassée, à abandonner.",
         "Retirez ssh-rsa de la directive HostKeyAlgorithms et gardez rsa-sha2-256, rsa-sha2-512 ou ssh-ed25519.",
         (_rfc(8332, "§1 et §5.1"), _anssi_crypto("RègleHachage.1 et RègleHachage.2"))),
    Rule("ssh-mac-weak", Level.MEDIUM, "MAC SSH trop faible",
         "Le serveur annonce un MAC fondé sur MD5 ou une étiquette de 64 bits, et un client qui le propose "
         "l'obtient. Ces MAC sortent des algorithmes admis par l'ANSSI.",
         "Retirez les MAC hmac-md5 et umac-64 de la directive MACs et gardez hmac-sha2-256-etm@openssh.com "
         "ou hmac-sha2-512-etm@openssh.com.",
         (_anssi_ssh("R15"), _anssi_crypto("RègleMAC.1 et RègleMAC.3"))),
    Rule("cert-expiring", Level.MEDIUM, "Certificat proche de son expiration",
         "Il reste moins de 30 jours et moins du quart de la durée de vie du certificat, alors qu'un renouvellement "
         "automatique a normalement lieu quand il en reste un tiers. Sans renouvellement, les connexions seront "
         "refusées ou signalées comme non sûres dès la date indiquée.",
         "Vérifiez que le renouvellement automatique fonctionne ; sinon, renouvelez le certificat avant la date "
         "indiquée.",
         (_rfc(5280, "§4.1.2.5"),
          Source("Let's Encrypt, Integration Guide", "When to Renew",
                 "https://letsencrypt.org/docs/integration-guide/"))),
    Rule("tls-no-pfs", Level.MEDIUM, "Suites TLS sans confidentialité persistante",
         "Ces suites n'utilisent pas d'échange de clés ECDHE ou DHE, celui qui protège les échanges passés. Avec "
         "un échange RSA, quiconque obtient un jour la clé du serveur peut déchiffrer le trafic déjà enregistré.",
         "Retirez les suites listées et ne gardez que des suites ECDHE ou, à défaut, DHE.",
         (_anssi_tls("R6"),)),
    Rule("spf-none", Level.MEDIUM, "SPF absent ou neutre",
         "Rien n'indique aux messageries quels serveurs ont le droit d'envoyer des courriels au nom du domaine. Un "
         "résultat neutre est traité comme une absence de SPF.",
         "Publiez un enregistrement SPF qui liste les serveurs d'envoi et se termine par « ~all » ou « -all ». Pour "
         "un domaine qui n'envoie pas de courriel : « v=spf1 -all ».",
         (_rfc(7208, "§4.7, §8.1, §8.2 et §10.1.2"),)),
    Rule("dmarc-weak", Level.MEDIUM, "DMARC absent ou limité à l'observation",
         "Sans règle DMARC valide, ou avec « p=none », rien ne demande aux messageries de bloquer les courriels qui "
         "usurpent votre domaine. Si l'enregistrement est absent, un domaine parent non vérifié par ce scan peut "
         "toutefois en fournir un.",
         "Publiez un enregistrement DMARC avec « p=none » et une adresse de rapports, corrigez les envois "
         "légitimes signalés, puis passez à « p=quarantine » ou « p=reject ».",
         (_rfc(9989, "§4.7, §4.10.1 et §5.1.7"),)),
    Rule("tlsa-unsigned", Level.MEDIUM, "Enregistrement DANE publié sans DNSSEC valide",
         "Un enregistrement TLSA n'a de valeur que si sa zone est signée et rattachée à sa zone parente. "
         "Ici, les clients l'ignorent : la protection attendue n'existe pas.",
         "Signez la zone avec DNSSEC et publiez l'enregistrement DS chez le parent, ou retirez les "
         "enregistrements TLSA.",
         (_rfc(6698, "§4.1"), _rfc(7672, "§2.1 et §2.2 (SMTP)"))),
    Rule("dnssec-no-ds", Level.MEDIUM, "DNSSEC activé sans enregistrement DS chez le parent",
         "La zone publie des clés DNSSEC, mais la zone parente ne les référence pas. Les résolveurs ne peuvent "
         "donc pas vérifier les réponses, et DNSSEC n'apporte en pratique aucune protection.",
         "Transmettez l'enregistrement DS à votre bureau d'enregistrement ou au gestionnaire de la zone parente.",
         (_rfc(4035, "§2.4 et §5.2"),)),
    Rule("dnssec-obsolete", Level.MEDIUM, "DNSSEC fondé sur SHA-1 ou un algorithme abandonné",
         "Ces algorithmes ne doivent plus servir à signer une zone. Les résolveurs doivent traiter comme non "
         "protégées les réponses signées seulement avec SHA-1 : DNSSEC n'apporte alors plus de protection.",
         "Passez la zone à ECDSAP256SHA256 (algorithme 13) en suivant la procédure de changement d'algorithme de "
         "votre hébergeur DNS, et publiez un enregistrement DS en SHA-256 (type 2).",
         (_rfc(9905, "§2"), _rfc(8624, "§3.1 et §3.3"))),
    Rule("rsa-2030", Level.INFO, "Clé RSA à remplacer avant 2031",
         "Les clés RSA de 2048 à 3071 bits restent admises jusqu'à la fin de 2030. À partir de 2031, l'ANSSI "
         "demande au moins 3072 bits.",
         "Prévoyez des clés RSA d'au moins 3072 bits ou des clés à courbe elliptique lors des prochains "
         "renouvellements.",
         (_anssi_crypto("RègleFactorisation.2"),)),
    Rule("ssh-mac-sha1", Level.INFO, "MAC SSH fondé sur SHA-1",
         "Le serveur annonce HMAC-SHA1, que le guide ANSSI sur OpenSSH autorise pour l'intégrité. "
         "SHA-1 reste une primitive que l'on cherche à faire disparaître à terme.",
         "Prévoyez de retirer hmac-sha1 de la directive MACs au profit de hmac-sha2-256-etm@openssh.com "
         "ou de hmac-sha2-512-etm@openssh.com, quand plus aucun client utile n'en dépend.",
         (_anssi_ssh("R15"),)),
    Rule("tls-no-13", Level.INFO, "TLS 1.3 non proposé",
         "TLS 1.3 est la version la plus sûre du protocole et celle que l'ANSSI demande de privilégier. "
         "TLS 1.2 reste acceptable s'il est bien configuré.",
         "Activez TLS 1.3 en conservant TLS 1.2 pour les clients qui en ont besoin.",
         (_anssi_tls("R3"),)),
    Rule("pqc-none", Level.INFO, "Aucun échange de clés post-quantique",
         "Un attaquant peut enregistrer le trafic aujourd'hui et le déchiffrer plus tard avec un ordinateur "
         "quantique. Cela compte surtout pour les données qui doivent rester confidentielles longtemps.",
         "Planifiez l'activation d'un échange de clés hybride, par exemple X25519MLKEM768 en TLS, mlkem768x25519-sha256 ou sntrup761x25519-sha512 en SSH, en commençant par "
         "les services qui transportent les données les plus sensibles.",
         (_anssi_crypto("RecoSécuLongTerme"), _anssi_pq_ssh("§3.2.1 et §4"), _FIPS_203)),
)
