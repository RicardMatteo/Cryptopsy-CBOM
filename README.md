# cbom

Inventaire cryptographique « boîte noire » d'un périmètre (domaines, services TLS, messagerie), exporté en CBOM CycloneDX 1.6.

## Ce que fait l'outil

- Couche 1 : certificats et clés publiques (toutes les chaînes servies, par exemple RSA et ECDSA), versions TLS, suites de chiffrement, groupes d'échange de clés, services SMTP/IMAP (STARTTLS), politique mail (SPF, DMARC).
- SSH : version du protocole, algorithmes proposés (échange de clés, clés d'hôte, chiffrements, MAC) et clés d'hôte, sans jamais s'authentifier.
- Couche 1.1 : groupes d'échange post-quantiques (ML-KEM hybride ou pur), DNSSEC, clés DKIM, DANE (TLSA), MTA-STS et TLS-RPT.
- Chaque information porte sa provenance. Ce qui n'a pas pu être déterminé est écrit explicitement « undetermined », jamais présenté comme une absence.

Ce que l'outil ne fait pas : pas de score de risque, pas d'analyse de conformité. Le rapport client (`cbom report`) signale des constats sourcés, sans note globale. JavaScript et applications mobiles ne sont pas couverts (reportés).

## Avertissement légal

`scan` envoie du trafic actif vers les cibles (connexions TLS, connexions SSH sans authentification, requêtes DNS, récupération de la politique MTA-STS). Ne le lancer que sur un périmètre couvert par une autorisation écrite du client. `discover` est passif : requêtes DNS et recherche dans les journaux Certificate Transparency (crt.sh), aucune connexion aux serveurs du client. Le scan refuse toute cible absente du fichier de cibles validé.

Résolution des noms : pour toute connexion active (TLS, STARTTLS, SSH, politique MTA-STS), seul le nom absolu (`www.example.com.`) est résolu, une fois, puis l'outil ne se connecte qu'aux adresses obtenues. Si la première ne répond pas à la connexion (refus, délai dépassé), le scan TLS essaie les suivantes, trois au plus, chacune avec le délai `--timeout` ; une seule est inventoriée, notée dans `cbom:tls:address`. Si aucune ne répond, la raison cite les adresses essayées. Pour SSH, la règle est la même (trois adresses au plus) : dès qu'une adresse a répondu, toutes les connexions suivantes vers cette cible, lecture des clés d'hôte comprise, vont à cette adresse. Les domaines `search` de `/etc/resolv.conf` ne sont donc jamais appliqués : un nom approuvé mais mort donne `DNS resolution failed`, jamais une connexion à un autre hôte. Conséquence pour `/etc/hosts` : c'est le résolveur du système qui décide. systemd-resolved en tient compte, mais la glibc seule (`hosts: files dns`) n'y trouve pas un nom absolu. Ne pas compter dessus pour rediriger une cible. `localhost` désigne toujours la boucle locale.

Adresses internes : un enregistrement DNS du client peut mener à une adresse privée, qui désignerait alors une machine du réseau d'où part le scan. Les adresses non publiques (privées, boucle locale, lien local, réservées, multicast) sont donc écartées. Un nom qui n'en a pas d'autre n'est pas contacté : la raison est `non-public address refused: <nom>: <adresses>`. Pour scanner volontairement un réseau interne, ajouter `--allow-private`. `localhost` et une adresse IP écrite telle quelle dans le fichier de cibles sont acceptés sans cette option.

Volume : une cible `tls`, `smtp` ou `imap` coûte environ 650 connexions, l'une après l'autre (une par suite de chiffrement et par version de TLS, une par groupe d'échange de clés). Un pare-feu, une sonde de détection ou l'anti-abus d'un serveur de messagerie peut réagir : prévenir l'équipe du client avant le scan. Le coût d'une cible `ssh` est donné plus bas.

Proxy : seule la recherche crt.sh de `discover` utilise le proxy de l'environnement (`https_proxy`, `no_proxy`) ; c'est alors lui qui résout `crt.sh`. Sans proxy, `crt.sh` est aussi résolu par son nom absolu. Les connexions vers les cibles ne passent jamais par un proxy.

## Installation

```
python3 -m venv .venv
.venv/bin/pip install -c requirements.lock -e '.[dev]'
```

Python 3.11 ou plus. Le moteur de scan TLS embarque son propre OpenSSL : la détection des groupes hybrides ML-KEM ne dépend pas de la version installée sur le poste. Seul un test local demande OpenSSL 3.5 ou plus ; il est sauté sinon. Les versions testées sont notées en tête de `requirements.lock`.

## Utilisation

Les commandes ci-dessous supposent `.venv/bin/cbom` dans le PATH (ou activer le venv).

### 1. Découverte

```
cbom discover example.com --output targets.txt
```

Plusieurs domaines possibles. Options : `--no-subdomains` (pas de recherche crt.sh), `--force` (écraser le fichier existant). Les avertissements (crt.sh injoignable, par exemple) sont affichés sur stderr et repris en commentaire dans le fichier.

Wildcard DNS : `discover` résout un libellé aléatoire sous chaque domaine (deux requêtes DNS passives, A et AAAA). S'il répond, un avertissement est émis (tout nom résout, les noms crt.sh peuvent être morts) et les noms qui pointent vers la même adresse que ce libellé reçoivent la mention `# crt.sh, same address as wildcard`. Ils restent proposés (des services réels partagent souvent cette adresse) : à vérifier avant le scan.

Hôtes de tiers : un nom du client peut être un alias (CNAME) vers un hébergeur, un CDN ou un service en ligne. La ligne est alors écrite en commentaire, avec `alias of third-party host <nom>`, et un avertissement en donne le nombre. C'est souvent le cas du site principal : décommenter la ligne si l'autorisation couvre aussi cet hébergement. Un nom qui pointe directement vers l'adresse d'un tiers, sans CNAME, n'est pas détecté. Les noms qui ne mènent qu'à des adresses non publiques sont aussi en commentaire.

### 2. Relecture du fichier de cibles

Seules les lignes non commentées sont scannées. Retirer ou commenter ce qui n'est pas autorisé.

```
# cbom targets generated 2026-01-01T09:00:00+00:00
scope example.com

dns example.com                # declared
tls example.com:443            # declared
tls www.example.com:443        # crt.sh
tls mta-sts.example.com:443    # MTA-STS example.com
smtp mx1.example.com:25        # MX example.com
imap imap.example.com:143      # SRV example.com
ssh bastion.example.com:22     # declared
# smtp mx.provider.example:25  # third-party host outside scope (MX example.com)
```

- `scope <domaine>` : obligatoire, une ou plusieurs lignes. Toute cible hors de ces domaines (ou sous-domaines) fait refuser le fichier. Un suffixe public (`com`, `gouv.fr`, `github.io`, d'après la Public Suffix List) est refusé, car il couvrirait des propriétaires sans rapport ; pour un site hébergé sous un tel suffixe, donner son nom complet (`client.github.io`). La même règle vaut pour `discover`.
- `dns <hôte>` : DNSSEC, DKIM, SPF/DMARC, MTA-STS. Pas de port.
- `tls <hôte>:<port>`, `smtp <hôte>:<port>`, `imap <hôte>:<port>` : port obligatoire. TLS direct pour `tls`, STARTTLS pour `smtp` et `imap`. DANE est aussi interrogé sur ces cibles.
- `ssh <hôte>:<port>` : version du protocole, algorithmes proposés et clés d'hôte, sans authentification. Port obligatoire.
- Les MX tiers (hors scope) sont proposés en commentaire : ne pas les décommenter sans autorisation de leur propriétaire, et le fichier serait de toute façon refusé tant qu'ils ne sont pas dans un `scope`.
- La ligne `tls mta-sts.<domaine>:443` est proposée si ce nom résout. Elle doit être présente (non commentée) pour que la politique MTA-STS soit téléchargée ; sinon le mode MTA-STS est `undetermined` (raison : cible non approuvée).
- `#` commence un commentaire. Les doublons sont ignorés.

Un fichier invalide donne le code retour 2 et le numéro de la ligne en cause. Pas de numéro quand l'erreur ne tient pas à une ligne : aucun `scope`, aucune cible approuvée, fichier non UTF-8.

### 3. Scan

```
cbom scan targets.txt --db client.sqlite --output cbom.json
```

- `--jobs` : nombre de cibles scannées en même temps, de 1 à 32 (défaut 1). Une adresse IP n'est jamais inventoriée par deux scans TLS ou SSH à la fois : plusieurs noms ou ports du même serveur passent l'un après l'autre. Le gain dépend donc du nombre de serveurs distincts. Le débit total depuis le poste augmente d'autant : en tenir compte si toutes les cibles sont derrière le même pare-feu.
- `--interval` : secondes entre deux débuts de cible, de 0 à 3600 (défaut 2), y compris avec `--jobs`.
- `--timeout` : délai réseau en secondes, entier de 1 à 300 (défaut 5).
- `--target-timeout` : temps maximal en secondes pour une cible `tls`, `smtp` ou `imap`, entier de 10 à 86400 (défaut 900). Une fois écoulé, plus aucune connexion n'est ouverte vers la cible et le scan passe à la suivante. Les tests terminés sont gardés, les autres sont `undetermined` (`time limit of the target reached`). Ils sont faits du plus utile au moins utile : certificats, TLS 1.3, groupes, TLS 1.2, puis les anciennes versions. La limite est vérifiée avant chaque connexion : celle en cours se termine d'abord.
- `--allow-private` : scanner aussi les noms qui mènent à des adresses non publiques (voir « Adresses internes »).
- Une ligne de progression par cible sur stderr : `[1/5] tls://example.com:443 ok` ou `[2/5] smtp://mx1.example.com:25 3 undetermined`. `1 undetermined, 2 partial` : deux observations sont établies mais il leur manque une information.
- Sur stdout : `N observations (U undetermined) -> cbom.json`, ou `(U undetermined, P partial)` s'il y a des observations partielles. U et P comptent des observations parmi les N. S'il reste des cibles non terminées, elles sont comptées à part : `N observations (U undetermined), M targets not completed -> cbom.json`.

#### SSH

Une cible `ssh` coûte 1 + N connexions : une pour lire l'identification et la liste d'algorithmes du serveur (`SSH_MSG_KEXINIT`), puis une par type de clé d'hôte annoncé (N, plafonné à 8), car le serveur ne présente qu'une clé par connexion. Les noms `ssh-rsa`, `rsa-sha2-256` et `rsa-sha2-512` désignent la même clé RSA et partagent une connexion. Les connexions se font l'une après l'autre, avec une pause de `--interval` secondes (au plus 0,5) entre deux.

- Le client se présente par `SSH-2.0-cbom`.
- Aucune authentification n'est jamais tentée : le client n'envoie que son identification, sa liste d'algorithmes et le début de l'échange de clés, puis ferme. Il ne lit ni n'écrit de `known_hosts`.
- Les journaux du serveur contiendront donc des fermetures avant authentification (« connection closed [preauth] », ou équivalent), une par connexion. À signaler à l'équipe du client avant le scan.
- `cbom discover` ne propose aucune ligne `ssh` : le port n'est pas deviné, les ajouter à la main dans le fichier de cibles.
- Les niveaux appliqués dans le rapport sont fixés dans le code, avec leur source (ANSSI DAT-NT-007 v1.3, ANSSI-FT-116, ANSSI-PG-083, RFC) ; il n'existe pas encore de fichier pour les modifier.

Chaque scan est un « run » enregistré dans le fichier SQLite.

Les fichiers de sortie (cibles et CBOM) sont écrits à part puis renommés : jamais de fichier à moitié écrit. Si le fichier `--output` d'un scan existe déjà, il est supprimé au démarrage, une fois les vérifications passées et avant la première collecte : après un arrêt brutal, l'ancien CBOM ne peut pas être pris pour le nouveau. Donner un autre nom pour garder l'ancien.

`--output` peut aussi désigner un flux (`/dev/stdout`, `/dev/fd/N`, un tube, un terminal) : le document y est écrit directement, sans fichier intermédiaire, et la ligne de résumé passe alors sur stderr, pour `scan`, `export` et `report`. Ainsi `cbom export --db client.sqlite --output /dev/stdout > cbom.json` donne un JSON sans rien d'autre.

Scan interrompu (Ctrl-C, ou SIGTERM) : ce qui a été collecté est conservé, le CBOM est quand même écrit, stderr affiche `scan interrupted: 12/66 targets completed` et le code retour est 130 (143 pour SIGTERM). Ce CBOM est marqué `cbom:run_status` = `incomplete` et chaque cible non terminée y figure comme composant `not-scanned`. Si toutes les cibles étaient déjà terminées, rien ne manque : le run est `complete`, seul le code retour signale l'arrêt. Un second signal arrête tout immédiatement. Après un plantage ou une coupure, `cbom export` produit le même CBOM incomplet. Relancer `cbom scan` crée un nouveau run ; `cbom resume` continue celui-ci.

Reprise :

```
cbom resume --db client.sqlite --output cbom.json              # dernier run
cbom resume --db client.sqlite --output cbom.json --run RUN_ID # run précis
```

Seules les cibles non terminées sont scannées, dans le même run et à partir du fichier de cibles enregistré avec lui. Une cible arrêtée à mi-chemin est refaite entièrement : ses anciennes observations restent dans la base, mais ne comptent plus. Les options de `scan` sont acceptées et ne sont pas enregistrées : redonner `--allow-private` si le premier scan l'utilisait. Un run complet, ou sans liste de cibles prévues (base ancienne), est refusé, de même qu'une base utilisée par un scan en cours. Le CBOM garde la date de début du run ; chaque composant porte sa propre date d'observation.

### 4. Export sans rescanner

```
cbom export --db client.sqlite --output cbom.json              # dernier run
cbom export --db client.sqlite --output cbom.json --run RUN_ID # run précis
```

L'export est déterministe : mêmes observations, même fichier octet pour octet. `cbom runs --db client.sqlite` liste les runs de la base, le plus récent d'abord : `RUN_ID`, date, état (`complete`, `incomplete` ou `unknown`) et cibles terminées. Le `RUN_ID` figure aussi dans `metadata.properties` (`cbom:run_id`) du CBOM. La base n'est pas modifiée. Pendant un scan, l'export montre la base à un instant précis. Si le run est incomplet, ou si rien ne prouve qu'il est complet, un avertissement est affiché sur stderr (code retour 0).

### 5. Rapport client

```
cbom report --db client.sqlite --output rapport.html              # dernier run
cbom report --db client.sqlite --output rapport.html --run RUN_ID # run précis
```

Un seul fichier HTML en français, sans ressource externe ni script : il s'ouvre hors ligne et se transmet tel quel. Comme l'export, il ne fait aucun scan, ne modifie pas la base et donne le même fichier octet pour octet pour un même run (aucune date de génération, seulement celle du scan). Mêmes avertissements et mêmes codes retour que `export`. Sur stdout : `N findings (H high, M medium, I info), U not verified -> rapport.html`.

Lire le rapport :

- **Synthèse** : les constats dans l'ordre où les traiter (Élevé, Moyen, Information), et pour chaque type de contrôle le nombre de cibles où il n'a pas pu être vérifié. Une paire cible-contrôle compte comme non vérifiée dès qu'une observation de ce contrôle est indéterminée ou partielle, que la cible n'a pas été terminée, ou qu'aucun résultat n'est enregistré.
- **Constats** : ce qui a été vu, où, pourquoi c'est un sujet, l'action conseillée et la source publiée (ANSSI, RFC, NIST). Une mention « À confirmer » signale un élément observé avec une confiance réduite.
- **Préparation post-quantique** : chaque service TLS ou SSH est dans une seule des trois listes (accepte l'échange hybride, ne l'accepte pas, non vérifié).
- **Inventaire** : tout ce qui a été observé, avec ou sans constat, y compris les serveurs SSH, leurs algorithmes et leurs clés d'hôte.
- **Certificats** : l'autorité (magasins Apple, Android, Windows, Mozilla et Java fournis avec le moteur de scan) et le nom du service sont vérifiés, sauf en SMTP sur le port 25, où le chiffrement est opportuniste et où la plupart des serveurs émetteurs ne contrôlent ni l'un ni l'autre. Une validation qui échoue pour une autre raison va dans « Non vérifié ».
- **Non vérifié** : toujours présente. Un contrôle indéterminé ne produit jamais de constat : absence de constat ne veut pas dire absence de problème.

Les textes lus sur le réseau sont affichés comme du texte, jamais interprétés, et les caractères invisibles y apparaissent sous la forme `\u202e`. Quand une cellule contient plusieurs enregistrements, chacun est sur sa ligne ; un saut de ligne à l'intérieur d'un enregistrement apparaît `\u000a`.

PDF : ouvrir le fichier dans un navigateur, Imprimer, Enregistrer au format PDF.

### 6. Constats pour d'autres outils

```
cbom findings --db client.sqlite --output constats.json
cbom findings --db client.sqlite --output constats.csv
```

Les constats du rapport, avec les mêmes règles, options et avertissements. Le format suit l'extension (`.csv`, sinon JSON) ; `--format json` ou `--format csv` l'impose, par exemple vers `/dev/stdout`.

- **JSON**, pour les scripts : `findings` (règle, niveau `high`, `medium` ou `info`, action, sources, et `places` : où le constat a été fait) et `not_verified`. Les valeurs observées y sont exactes.
- **CSV**, pour un tableur : une ligne par endroit, séparateur `;`, UTF-8 avec BOM (Excel en français l'ouvre directement). Une valeur qui commence par `=`, `+`, `-` ou `@` est précédée d'une apostrophe : lue sur le réseau, elle ne doit pas devenir une formule.
- Les deux contiennent les points non vérifiés (`not_verified`, ou lignes `not-verified`) : une cible sans constat mais non vérifiée n'est pas une cible saine.

Les règles (condition, niveau, explication, action, source) sont dans `src/cbom/report/rules.py` et `src/cbom/report/findings.py`. Leur version figure en bas du rapport.

Codes retour : 0 succès, 1 échec (fichier de sortie déjà présent pour discover, base inexistante, vide ou run inconnu pour export, report, findings, runs et resume, run impossible à reprendre, base utilisée par un autre scan, fichier de cibles illisible, base illisible ou corrompue, sortie impossible à écrire, aucun serveur DNS configuré sur le poste, CBOM non conforme au schéma), 2 entrée invalide (option inconnue, manquante ou hors limites, domaine invalide, fichier de cibles incorrect, sans cible ou non UTF-8, dossier de sortie inexistant, dossier de la base inexistant pour scan, sortie qui est un dossier, dans un dossier non accessible en écriture, identique à un fichier d'entrée ou réservée à SQLite : `<base>-journal`, `-wal`, `-shm`), 130 scan interrompu par Ctrl-C, 143 par SIGTERM (CBOM écrit ; `cbom:run_status` dit s'il est complet). Une base inexistante n'est pas une erreur pour scan : il la crée.

## Lire le CBOM

Toutes les propriétés ont le préfixe `cbom:`.

| Propriété | Sens |
|---|---|
| `cbom:run_status` | dans `metadata.properties` : `complete` (toutes les cibles prévues ont été traitées), `incomplete` (scan interrompu) ou `unknown` (base créée avant l'enregistrement de cette information : des cibles peuvent manquer) |
| `cbom:status` | `determined` ou `undetermined` |
| `cbom:undetermined_reason` | pourquoi on n'a pas pu conclure (présent si undetermined) |
| `cbom:undetermined_detail` | message technique brut de l'outil de scan, quand il existe (absent des bases antérieures) |
| `cbom:partial_gap` | sur un composant `determined` : information manquante et sa raison, par exemple `mtasts:mode: policy fetch failed: HTTP 404`, ou `mtasts:policy: policy may be truncated` quand le serveur n'annonce pas la taille de la politique (des lignes `mx` peuvent manquer). Absent des bases antérieures, où seule la valeur `undetermined` de la propriété concernée (`cbom:mtasts:mode`, `cbom:dnssec:ds_status`, `cbom:dane:dnssec`) signale le manque |
| `cbom:provenance:method`, `:confidence`, `:source`, `:observed_at` | comment, avec quelle confiance, par quel collecteur et quand |
| `cbom:asset` | `service` : service injoignable, ce n'est pas un actif crypto. `collector-error` : un collecteur a planté sur cette cible (nom : `<collecteur> on <uri>`). `not-scanned` : cible prévue mais non terminée avant l'interruption du scan (nom : l'uri) ; sans provenance, puisque rien n'a été conclu. Une cible interrompue à mi-chemin garde aussi ses observations |
| `cbom:tls:address` | sur les versions TLS : adresse IP réellement inventoriée. Les autres adresses du même nom ne le sont pas. Absent des bases antérieures |
| `cbom:tls:dh_size` | sur les versions TLS : suite et taille en bits des paramètres Diffie-Hellman éphémères ; `too-short` quand le moteur de scan les a refusés car trop courts. Absent des bases antérieures |
| `cbom:starttls:present` | `false` : le serveur SMTP a répondu sans proposer STARTTLS, il ne chiffre pas. Le composant `service` reste présent, puisque rien d'autre n'a pu être inventorié |
| `cbom:pqc` | sur les groupes d'échange de clés : `none`, `hybrid` ou `pure` |
| `cbom:dane:dnssec` | état DNSSEC de la zone portant les TLSA : `signed`, `island` (clés sans DS chez le parent), `unsigned` ou `undetermined` |
| `cbom:dnssec:ds_status` | `present`, `absent` ou `undetermined` |

Limite : le moteur de scan ne cherche un second certificat (RSA et ECDSA sur le même service) qu'en TLS 1.2. Un serveur qui accepte TLS 1.3 mais pas TLS 1.2 ne montre que son certificat par défaut ; ce certificat porte alors `cbom:partial_gap` = `cert: other certificates of <hôte>:<port> not checked (TLS 1.2 not accepted)`. S'il est illisible, ce texte est ajouté à `cbom:undetermined_reason`.

Lignes illisibles : si une observation enregistrée est incomplète ou contient une valeur du mauvais type (base ancienne ou endommagée), son composant est `undetermined` avec la raison `stored observation could not be read`, et le reste du CBOM est exporté.

Délais TLS : un serveur qui ne répond pas à une négociation ne l'a pas refusée. Une version de TLS restée sans réponse est `undetermined` (`TLS handshake timed out for N cipher suites`), et si c'est TLS 1.3, ses groupes d'échange de clés le sont aussi. Quand seules certaines suites d'une version acceptée restent sans réponse, la version porte un `cbom:partial_gap`. Limite : le moteur de scan ne distingue pas un groupe refusé d'un groupe resté sans réponse. Un équipement qui bloque seulement les échanges post-quantiques (messages plus longs) sera donc vu comme ne les acceptant pas.

Les clés DKIM non trouvées apparaissent comme un composant undetermined dont l'identifiant est `dkim:<domaine>:unknown-selectors` : seuls les sélecteurs courants sont testés, l'absence de résultat ne prouve pas l'absence de DKIM. Si la recherche d'un wildcard `*._domainkey` échoue, les clés trouvées sont gardées avec une confiance `medium` et un `cbom:partial_gap` : leur sélecteur n'est pas confirmé. Plusieurs enregistrements SPF (ou DMARC) pour un même domaine donnent un composant undetermined (`multiple v=spf1 records`) : aucune politique ne s'applique, les enregistrements trouvés sont dans `cbom:mail:record`. De même, plusieurs enregistrements DKIM différents à un même sélecteur donnent `multiple DKIM records` pour ce sélecteur, avec les enregistrements dans `cbom:dkim:record`.

Un certificat porte le nom de son CN, à défaut son premier SAN, à défaut `certificate 1a2b3c4d` (début de l'empreinte). Les clés publiques suivent la même règle : `EC-384 (CN)`, `EC-384 (SAN)` ou `EC-384 (key 1a2b3c4d)`.

Les textes lus sur le réseau peuvent contenir des caractères invisibles ou qui inversent le sens de lecture : le CBOM les montre sous la forme `\u202e`. La base garde le texte d'origine.

Exemples avec jq :

```
# Tout ce qui manque, avec la raison : composants undetermined et informations partielles
jq -r '.components[] | .name as $n | .properties[]?
  | select(.name=="cbom:undetermined_reason" or .name=="cbom:partial_gap") | [$n, .value] | @tsv' cbom.json

# Base antérieure à cbom:partial_gap : propriétés dont la valeur est undetermined
jq -r '.components[] | .name as $n | .properties[]?
  | select(.name!="cbom:status" and .value=="undetermined") | [$n, .name] | @tsv' cbom.json

# Le scan est-il allé au bout ?
jq -r '.metadata.properties[] | select(.name=="cbom:run_status") | .value' cbom.json

# Collecteurs en erreur
jq -r '.components[] | select(any(.properties[]?; .name=="cbom:asset" and .value=="collector-error")) | .name' cbom.json

# Groupes d'échange de clés post-quantiques
jq -r '.components[] | select(any(.properties[]?; .name=="cbom:pqc" and .value!="none")) | .name' cbom.json

# État DNSSEC des enregistrements DANE
jq -r '.components[] | select(any(.properties[]?; .name=="cbom:dane:dnssec")) | [.name, (.properties[] | select(.name=="cbom:dane:dnssec") | .value)] | @tsv' cbom.json
```

## Confidentialité

Les fichiers créés (base, cibles, CBOM, rapport) ne sont lisibles que par leur propriétaire (mode 0600). Un fichier existant garde ses permissions : pour une base créée par une version antérieure, faire `chmod 600`.

Le fichier `.sqlite` contient les données brutes collectées chez le client (chaînes de certificats, enregistrements DNS, réponses des serveurs). Il reste en local, n'est jamais livré et ne se commite pas. Seul le CBOM exporté peut être transmis, après relecture.

## Tests

```
.venv/bin/pytest
```

Aucun accès réseau externe : les tests utilisent des serveurs locaux et des résolveurs simulés.
