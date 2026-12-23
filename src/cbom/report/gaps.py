"""What could not be checked, in plain words. An unknown reason is still a gap, with its original text."""
import re
from collections.abc import Sequence
from dataclasses import dataclass

from cbom.core.model import AssetKind, Observation
from cbom.core.store import RunState, RunStatus
from cbom.report.values import partial_gaps, policy, text, truncated_list

WHOLE_TARGET = "Cible entière"
UNEXPLAINED = "Ce contrôle n'a pas abouti."


@dataclass(frozen=True)
class Gap:
    target: str
    control: str
    explanation: str
    detail: str
    partial: bool  # True: the rest of the observation is in the inventory


_CONTROLS = {
    AssetKind.SERVICE: "Service TLS", AssetKind.PROTOCOL: "Version de TLS", AssetKind.TLS_GROUP: "Échange de clés",
    AssetKind.CERTIFICATE: "Certificat", AssetKind.DKIM_KEY: "DKIM", AssetKind.DNSSEC_ZONE: "DNSSEC",
    AssetKind.DNSSEC_KEY: "DNSSEC", AssetKind.DANE: "DANE", AssetKind.MAIL_POLICY: "Politique de messagerie",
    AssetKind.COLLECTOR_ERROR: "Contrôle interrompu", AssetKind.SSH_SERVER: "Version SSH",
    AssetKind.SSH_ALGORITHM: "Algorithmes SSH", AssetKind.SSH_HOST_KEY: "Clé d'hôte SSH",
    AssetKind.STARTTLS: "STARTTLS",
}
_SERVICES = {"ssh": "Service SSH"}  # by kind of target; "Service TLS" otherwise
_POLICIES = {"spf": "SPF", "dmarc": "DMARC", "mta-sts": "MTA-STS", "tls-rpt": "TLS-RPT"}
_COLLECTORS = {"dns.dane": "DANE", "dns.dnssec": "DNSSEC", "dns.dkim": "DKIM", "dns.mailpolicy": "SPF et DMARC",
               "mail.mtasts": "MTA-STS et TLS-RPT", "ssh": "Service SSH"}

# Beginning of a reason -> explanation. The first match wins.
_REASONS = (
    ("DNS resolution failed", "Le nom de la cible n'a pas pu être traduit en adresse."),
    ("non-public address refused", "Le nom de la cible mène à une adresse interne ou réservée : l'outil ne l'a pas "
                                   "contactée."),
    ("scan command error", "Le test a échoué avant de donner un résultat."),
    ("time limit of the target reached", "Le temps accordé à cette cible était écoulé avant la fin de ce test : le "
                                         "serveur répond lentement, ou a cessé de répondre pendant le scan."),
    ("TLS handshake timed out for ", "Le serveur n'a pas répondu à certaines propositions dans le délai prévu : "
                                     "impossible de dire s'il les accepte."),
    ("TLS 1.3 handshake timed out", "Le serveur n'a pas répondu aux propositions TLS 1.3 : ses groupes d'échange de "
                                    "clés dans cette version, dont les post-quantiques, restent inconnus."),
    ("no clear answer to post-quantum", "Le serveur, ou un équipement placé devant lui, n'a pas répondu à un échange de "
                                        "clés post-quantique : impossible de dire s'il le refuse."),
    ("chain validation inconclusive", "La vérification de la chaîne de certificats a échoué pour une raison qui ne "
                                      "permet pas de dire si l'autorité est reconnue."),
    ("certificate could not be read", "Le certificat n'a pas pu être lu."),
    ("unreadable ", "Un certificat présenté par le service n'a pas pu être lu."),
    ("unsupported public key type", "Un certificat contient un type de clé que l'outil ne sait pas lire."),
    ("other certificates of ", "Le service refuse TLS 1.2, nécessaire pour demander ses éventuels autres certificats."),
    ("DNS error:", "La requête DNS n'a pas abouti."),
    ("multiple ", "Plusieurs enregistrements sont publiés là où un seul est permis : aucun ne peut être retenu."),
    ("not a zone apex", "Ce nom n'est pas la racine d'une zone DNS : DNSSEC se vérifie sur la zone qui le contient."),
    ("no DKIM key at known selectors", "Aucune clé trouvée sous les noms de sélecteurs courants, ce qui ne prouve pas "
                                       "que DKIM est absent."),
    ("wildcard DKIM record", "Le domaine répond la même chose pour tout sélecteur : les clés réelles ne peuvent pas "
                             "être distinguées."),
    ("wildcard check failed", "Le test des réponses génériques du domaine a échoué : les clés DKIM trouvées restent à "
                              "confirmer."),
    ("DNS errors on", "Certains sélecteurs DKIM n'ont pas pu être interrogés."),
    ("MX lookup failed", "Les serveurs de messagerie n'ont pas pu être lus : des sélecteurs DKIM ont pu être oubliés."),
    ("unparseable DKIM public key", "La clé DKIM publiée n'a pas pu être lue."),
    ("DNSSEC state of the zone", "L'état DNSSEC de la zone qui contient l'enregistrement n'a pas pu être lu."),
    ("the records are in an unapproved zone", "Les enregistrements se trouvent dans une zone hors du périmètre "
                                              "autorisé, dont l'état DNSSEC n'a pas été lu."),
    ("tls mta-sts.", "L'hôte qui publie la politique MTA-STS ne fait pas partie des cibles autorisées."),
    ("policy could not be read", "La politique MTA-STS n'a pas pu être lue."),
    ("policy fetch failed", "La politique MTA-STS n'a pas pu être téléchargée."),
    ("invalid policy", "La politique MTA-STS a été téléchargée, mais son contenu n'est pas valide."),
    ("policy may be truncated", "La politique MTA-STS reçue est peut-être incomplète."),
    ("ssh connection failed", "La connexion au serveur SSH a échoué : il n'a pas répondu ou l'a refusée."),
    ("no SSH identification string", "Le service a répondu, mais ne s'est pas présenté comme un serveur SSH."),
    ("timed out before SSH identification string", "Le serveur SSH ne s'est pas présenté dans le délai prévu."),
    ("server disconnected", "Le serveur SSH a coupé la connexion avant la fin de l'échange."),
    ("SSH protocol 1 only", "Le serveur n'accepte que la version 1 du protocole SSH (SSH 1), dont l'outil "
                            "n'inventorie ni les algorithmes ni les clés d'hôte."),
    ("key exchange init not read", "Le serveur SSH s'est présenté, mais sa liste des algorithmes proposés n'a pas pu "
                                   "être lue."),
    ("host key not retrieved: no common key exchange method",
     "Le serveur ne propose aucune méthode d'échange de clés que l'outil sait utiliser : ses clés d'hôte n'ont pas "
     "pu être demandées."),
    ("host key not retrieved: connection limit",
     "Le serveur annonce plus de types de clés d'hôte que le nombre de connexions que l'outil s'autorise : les "
     "suivants n'ont pas été demandés."),
    ("host key not retrieved", "La clé d'hôte de ce type, annoncée par le serveur, n'a pas pu être obtenue."),
)
_TRUNCATED = ("Le serveur annonce une liste d'algorithmes trop longue : seuls les premiers noms ont été examinés, "
              "ceux au-delà n'ont pas été vus.")

# Inside "connectivity error: ...": the reason of the collector, or the exception name stored by older versions.
_CONNECTIVITY = (
    (r"the server only supports SSL 2\.0|.*Server only supports SSL 2\.0",
     "Le serveur n'accepte que SSL 2.0, et l'outil ne peut pas en inventorier le détail."),
    (r"STARTTLS negotiation failed|\S*ServerRejectedOpportunisticTlsNegotiation: .*Unexpected error while performing",
     "Le passage en connexion chiffrée (STARTTLS) a échoué."),
    (r"STARTTLS not offered", "Le serveur ne propose pas STARTTLS : il n'y a pas de connexion TLS à inventorier."),
    (r"STARTTLS rejected|\S*ServerRejectedOpportunisticTlsNegotiation",
     "Le serveur a refusé le passage en connexion chiffrée (STARTTLS)."),
    (r"no TLS version or cipher suite|\S*ServerTlsConfigurationNotSupported",
     "Le serveur a été joint, mais il a refusé toutes les négociations TLS. Il ne sert peut-être pas ce nom, ou "
     "n'accepte rien de ce que l'outil propose."),
    (r"time limit of the target reached", "Le temps accordé à cette cible était écoulé avant qu'une connexion TLS soit "
                                          "établie."),
    (r"connection timed out|\S*ConnectionToServerTimedOut", "Le serveur n'a pas répondu dans le délai prévu."),
    (r"connection refused or reset|\S*ServerRejectedConnection", "Le serveur a refusé ou coupé la connexion."),
    (r"TLS handshake timed out|\S*TlsHandshakeTimedOut", "La négociation TLS n'a pas abouti dans le délai prévu."),
    (r"TLS handshake rejected|\S*ServerRejectedTlsHandshake", "Le serveur a refusé la négociation TLS."),
    (r"connection failed|\S*ConnectionToServerFailed", "La connexion au serveur a échoué."),
)
_TRIED = re.compile(r"(?:^|; )(.+?) \(tried [^)]*\)", re.DOTALL)


def _connectivity(text: str) -> str:
    """One cause per group of addresses tried; older versions give a single cause, without address."""
    causes = {next((fr for pattern, fr in _CONNECTIVITY if re.match(pattern, cause, re.DOTALL)),
                   "Aucune connexion TLS n'a pu être établie avec le service.")
              for cause in _TRIED.findall(text) or [text]}
    return causes.pop() if len(causes) == 1 else "Le service n'a répondu correctement à aucune des adresses essayées."


def explain(reason: str) -> str:
    prefix, sep, rest = reason.partition("connectivity error: ")
    if sep and not prefix:
        return _connectivity(rest)
    if re.match(r"\S+ list truncated at ", reason):  # an SSH server's KEXINIT name list
        return _TRUNCATED
    if re.match(r"\S+ failed: ", reason):  # runner: "<collector> failed: <exception>"
        return "Une erreur de l'outil a interrompu ce contrôle."
    return next((text for start, text in _REASONS if reason.startswith(start)), UNEXPLAINED)


def _control(o: Observation) -> str:
    if o.kind is AssetKind.PROTOCOL:
        match = re.fullmatch(r"(SSL|TLS)v(\d)(?:\.(\d))?", text(o.attributes, "version") or o.key.rpartition(":")[2])
        return f"{match[1]} {match[2]}.{match[3] or 0}" if match else _CONTROLS[o.kind]
    if o.kind is AssetKind.MAIL_POLICY:
        return _POLICIES.get(policy(o), _CONTROLS[o.kind])
    if o.kind is AssetKind.SERVICE:
        return _SERVICES.get(o.target.partition("://")[0], _CONTROLS[o.kind])
    if o.kind is AssetKind.COLLECTOR_ERROR:
        if o.source.startswith("tls."):
            return _CONTROLS[AssetKind.SERVICE]
        return _COLLECTORS.get(o.source, _CONTROLS[o.kind])
    return _CONTROLS[o.kind]


def _partial_controls(o: Observation, gap: str) -> tuple[str, ...]:
    """A truncated KEXINIT list of an SSH server is a gap of its algorithms, and of its host keys for the host-key
    list, not of its version."""
    name = truncated_list(gap) if o.kind is AssetKind.SSH_SERVER else None
    if name is None:
        return (_control(o),)
    return (_CONTROLS[AssetKind.SSH_ALGORITHM],) + (_CONTROLS[AssetKind.SSH_HOST_KEY],) * (name == "host_key")


def _of(o: Observation) -> list[Gap]:
    if o.determined:  # "<property>: <reason>"
        return [Gap(o.target, control, explain(gap.partition(": ")[2]), gap, True)
                for gap in partial_gaps(o) for control in _partial_controls(o, gap)]
    reason, detail = str(o.attributes.get("reason") or ""), o.attributes.get("detail")
    return [Gap(o.target, _control(o), explain(reason), f"{reason} [{detail}]" if detail else reason, False)]


def collect(observations: Sequence[Observation], state: RunState) -> tuple[Gap, ...]:
    gaps = [gap for o in observations for gap in _of(o)]
    seen = {o.target for o in observations}
    for target in state.missing:
        if state.status is RunStatus.UNKNOWN:
            explanation = "Aucun résultat n'est enregistré pour cette cible."
        elif target in seen:
            explanation = "Le scan s'est arrêté pendant le contrôle de cette cible."
        else:
            explanation = "Le scan s'est arrêté avant cette cible."
        gaps.append(Gap(target, WHOLE_TARGET, explanation, "", False))
    return tuple(sorted(gaps, key=lambda g: (g.target, g.control, g.detail, g.partial)))
