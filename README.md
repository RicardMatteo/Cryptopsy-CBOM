# cbom

Inventaire cryptographique d'un périmètre (domaines, services TLS, messagerie, SSH), vu de l'extérieur. Produit un CBOM CycloneDX 1.6, un rapport client en HTML et une liste de constats en JSON ou CSV.

## Fonctionnement

1. **`discover`** cherche les services d'un domaine (DNS et journaux de certificats crt.sh), sans s'y connecter, et propose un fichier de cibles.
2. **Relire ce fichier** et retirer ce qui ne doit pas être scanné. Seules ses lignes actives seront contactées.
3. **`scan`** interroge chaque cible et enregistre ce qu'il observe dans une base SQLite.
4. **`export`, `report` et `findings`** produisent les documents à partir de la base, sans rescanner.

| Cible | Ce qui est relevé |
|---|---|
| `tls`, `smtp`, `imap` | certificats, versions de TLS, suites, échange de clés (dont post-quantique), DANE |
| `ssh` | version, algorithmes et clés d'hôte, sans authentification |
| `dns` | DNSSEC, DKIM, SPF, DMARC, MTA-STS, TLS-RPT |

Ce qui n'a pas pu être vérifié est marqué `undetermined` avec la raison, jamais présenté comme une absence.

## Installation

Python 3.11 ou plus.

```
python3 -m venv .venv
.venv/bin/pip install -c requirements.lock -e '.[dev]'
source .venv/bin/activate
```

## Utilisation

```
cbom discover example.com --output targets.txt
# relire targets.txt
cbom scan targets.txt --db client.sqlite --output cbom.json
cbom report --db client.sqlite --output rapport.html
cbom findings --db client.sqlite --output constats.csv   # ou .json
```

### Fichier de cibles

```
scope example.com              # obligatoire : toute cible hors de ces domaines est refusée

dns example.com
tls www.example.com:443
tls mta-sts.example.com:443    # nécessaire pour lire la politique MTA-STS
smtp mx1.example.com:25
imap imap.example.com:143
ssh bastion.example.com:22     # à ajouter à la main, discover n'en propose pas
# smtp mx.provider.example:25  # ligne commentée : ignorée
```

`discover` met en commentaire les hôtes de tiers (CDN, hébergeur, MX externe). C'est souvent le cas du site principal : décommenter ce qui doit être scanné.

### Options de `scan`

| Option | Effet | Défaut |
|---|---|---|
| `--jobs` | cibles scannées en même temps, jamais deux scans TLS ou SSH sur une même adresse IP | 1 |
| `--interval` | secondes entre deux débuts de cible | 2 |
| `--timeout` | délai réseau, en secondes | 5 |
| `--target-timeout` | durée maximale d'une cible TLS, SMTP ou IMAP, en secondes | 900 |
| `--allow-private` | accepte les noms qui mènent à une adresse interne | non |

Une cible TLS, SMTP ou IMAP demande environ 650 connexions, une cible SSH au plus 9 : un pare-feu ou une sonde peut réagir.

### Runs et reprise

Chaque scan est un « run » de la base. Les commandes utilisent le dernier, ou celui donné par `--run RUN_ID`.

```
cbom runs --db client.sqlite                          # liste des runs
cbom resume --db client.sqlite --output cbom.json     # termine un scan interrompu
cbom export --db client.sqlite --output cbom.json     # refait le CBOM d'un run
```

Après Ctrl-C, ce qui a été collecté est gardé et le CBOM est écrit, marqué incomplet. `resume` accepte les options de `scan` : elles ne sont pas enregistrées, il faut donc les redonner.

## Lire les résultats

- **Rapport** : constats classés par niveau, avec l'action conseillée et la source (ANSSI, RFC, NIST), préparation post-quantique, inventaire, et ce qui n'a pas pu être vérifié. Une cible sans constat mais non vérifiée n'est pas forcément saine.
- **CBOM** : les propriétés de l'outil commencent par `cbom:`. Les principales :

| Propriété | Sens |
|---|---|
| `cbom:run_status` | `complete`, `incomplete` ou `unknown` (dans `metadata`) |
| `cbom:status` | `determined` ou `undetermined` |
| `cbom:undetermined_reason` | pourquoi l'outil n'a pas pu conclure |
| `cbom:partial_gap` | information manquante sur un élément observé |
| `cbom:pqc` | échange de clés : `none`, `hybrid`, `pure` ou `unknown` |
| `cbom:provenance:*` | méthode, confiance, source et date de l'observation |

Lister tout ce qui manque, avec la raison :

```
jq -r '.components[] | .name as $n | .properties[]?
  | select(.name=="cbom:undetermined_reason" or .name=="cbom:partial_gap") | [$n, .value] | @tsv' cbom.json
```

La base contient les données brutes du client : elle ne se livre pas et ne se commite pas.

## Limites

- Une seule adresse IP est inventoriée par nom.
- DKIM : seuls les sélecteurs courants sont testés. Ne rien trouver ne prouve pas l'absence de DKIM.
- Un second certificat (RSA et ECDSA) n'est cherché qu'en TLS 1.2.
- Un groupe post-quantique resté sans réponse est vu comme refusé.

## Développement

`pytest` lance les tests, sans accès au réseau externe. Les règles du rapport et leurs sources sont dans `src/cbom/report/rules.py`.

Codes retour : 0 succès, 1 échec, 2 entrée invalide, 130 ou 143 scan interrompu.
