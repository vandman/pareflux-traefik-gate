<!-- FR: Explique les limites et preuves du moteur. EN: Explains engine limits and evidence. Called by: operators; Calls: configuration reference. -->
# Moteur de protection et politiques de panne

[English](security-runtime.EN.md) · [Configuration](configuration.FR.md)

## Cycle de vie du moteur et décisions

Gate a besoin de CrowdSec ; Control est la console facultative. Les configurations
amont résolues identiques partagent un moteur, ses tâches de synchronisation et
son cache. Une autre clef ou un autre certificat crée un moteur distinct. La
libération du dernier contexte de configuration Traefik annule les tâches et
appels HTTP.

Le moteur stream effectue une première synchronisation avant d’annoncer un état
sain. Chaque interrogation demande un instantané complet pour éviter de perdre
des changements pendant un rechargement ou entre consommateurs. L’intervalle par
défaut est de 60 secondes ; le réduire augmente le travail de LAPI et de
Traefik/Yaegi. `alone` interroge l’API centrale toutes les deux heures et utilise
le même magasin de décisions.

Les décisions actives sont indexées par identifiant et préfixe IPv4/IPv6. Un
blocage est prioritaire sur un captcha, même avec des plages superposées.
Supprimer un identifiant ne supprime pas un autre blocage applicable. Les
adresses, durées et portées non prises en charge sont ignorées et comptées dans
les journaux et `skipped_decisions`.

Le magasin n’évince jamais de blocage actif. `streamDecisionCapacity` vaut
262144 par défaut (maximum 1000000). Sa saturation conserve les blocages connus
et **refuse immédiatement les clients inconnus**, avec une erreur explicite,
jusqu’à ce qu’un instantané complet tienne dans la limite. Ajouter des abonnements
à des listes demande donc de surveiller leur taille et d’adapter la capacité.
Il n’existe pas d’option autorisant les inconnus en cas de saturation.

Les instantanés sont décodés entrée par entrée ; une troncature, une clef racine
dupliquée ou une valeur excessive ne remplace jamais les décisions actives.
Les opérations JSON sont limitées à 64 Kio plus la lecture anticipée native.
La réponse est plafonnée à 512 octets par emplacement configuré plus 1 Mio,
avec un minimum de 16 Mio et un maximum de 256 Mio. Une réponse exceptionnellement
volumineuse reste une erreur de synchronisation même si le nombre de décisions tient.

## Choisir live ou stream

`live` évite de transférer un flux complet, mais les absences du cache dépendent
de la latence et de la disponibilité LAPI. Les résultats sans ban sont conservés
pendant `defaultDecisionSeconds` (60 secondes par défaut) ; les bans/captchas
pendant le minimum entre leur durée restante et ce réglage. À zéro, ni les bans ni
les résultats sans ban ne sont mis en cache. Il n’existe
pas d’invalidation poussée en live : ajouter ou retirer une décision n’invalide
pas une réponse déjà en cache. `none` supprime ce délai de cache et interroge LAPI
à chaque requête. Les réponses déjà en cache `live` restent utilisables pendant
une panne LAPI ; une absence du cache est refusée si la consultation échoue,
sans option configurable d’ouverture en panne live.

`stream` cherche les IP/plages localement sans attendre LAPI pour chaque requête,
mais l’application ou le retrait d’un ban dépend du prochain instantané complet
réussi. Il demande de la mémoire pour tout le flux et continue d’appliquer les
décisions locales non expirées pendant une panne. L’expiration supprime la
correspondance même sans rafraîchissement ; la politique de panne pour les
clients inconnus s’applique alors indépendamment. Choisir selon la taille du
flux, la fraîcheur requise, la charge et la politique de panne ; AppSec reste une
dépendance distincte lorsque l’inspection est activée, quel que soit le mode.

Les options de panne et AppSec appartiennent à chaque configuration de middleware
et participent aussi à l’empreinte du moteur. Des politiques différentes peuvent
donc créer des moteurs distincts et doubler les interrogations complètes du même
LAPI. Un middleware permissif de routeur ne peut pas assouplir celui, plus strict,
déjà attaché à son entrypoint : les deux s’exécutent si leurs politiques diffèrent.
Limiter les politiques distinctes aux bons routeurs ou à des entrypoints séparés ;
les politiques identiques ne s’exécutent qu’une fois. Cette restriction concerne
les décisions de sécurité des middlewares, pas les échéances du transport.

L’enregistrement de moteur est journalisé en INFO avec le mode et le nombre de
moteurs actifs ; la réutilisation en DEBUG. Des politiques ou identifiants
différents expliquent des moteurs supplémentaires ; leurs empreintes et
identifiants ne sont jamais journalisés.

En live, envisager explicitement `httpTimeoutSeconds: 1` ou `2` pour borner la
latence des absences du cache (le défaut commun LAPI/CAPI reste 10 secondes).
Garder `defaultDecisionSeconds: 60` pour un délai de cache borné, ou choisir `0`
pour interroger LAPI à chaque requête. En stream, choisir `updateIntervalSeconds`
pour la fraîcheur des décisions et `crowdsecStreamUnreachableBlock` pour la
politique de panne requise. Les réglages de panne AppSec restent indépendants ;
aucun n’autorise un ban de sécurité réel.

```yaml
crowdsecMode: live
httpTimeoutSeconds: 2
defaultDecisionSeconds: 60
```

## Pannes des services amont

Un refus pendant une panne amont protège le trafic lorsque Gate ne peut plus le
vérifier ; cela ne signifie pas nécessairement que Gate lui-même est tombé en panne.

| Situation | Comportement par défaut |
| --- | --- |
| Aucun succès de synchronisation depuis le démarrage | Refuser les clients inconnus |
| Panne stream après une synchronisation réussie | Conserver les blocages non expirés ; refuser les inconnus seulement après **à la fois** plus de 3 échecs consécutifs et plus de 60 secondes depuis le dernier succès |
| `updateMaxFailure: -1` | Désactiver la transition liée au compteur ; la grâce écoulée seule ne rend pas bloquant un flux auparavant sain |
| Échec de connexion AppSec ou HTTP 502/503/504 | Après inspection réussie, tolérer tant que le dernier succès date d’au plus 60 secondes **ou** que le compteur ne dépasse pas 3 ; refuser après dépassement des deux |
| Expiration d’inspection AppSec, HTTP 500 ou refus de sécurité | Aucune grâce de panne ; refuser |
| Échec d’interrogation LAPI en live/none | Refuser |

`failureGraceSeconds` et `updateMaxFailure` modifient ces défauts. Mettre
`updateMaxFailure: -1` maintient aussi les erreurs AppSec admissibles dans la
grâce après un premier succès. `crowdsecStreamUnreachableBlock: false` autorise
les clients inconnus pendant une panne du flux.
`crowdsecAppsecUnreachableBlock: false` autorise les échecs d’établissement de
connexion ; `crowdsecAppsecFailureBlock: false` autorise les HTTP 502/503/504.
Aucun des deux n’autorise les expirations d’inspection, HTTP 500 ou attaques.
Le code configurable des blocages est distinct des erreurs techniques 408/413/503.

## Inspection AppSec

| Limite | Défaut / plafond |
| --- | --- |
| Préfixe de corps inspecté | 1 Mio ; configurable jusqu’à 16 Mio |
| Corps trop volumineux | HTTP 413 sauf inspection partielle explicitement configurée |
| Budget lecture du corps et inspection | 3 secondes ; annulation cliente propagée |
| Mémoire commune des tampons | 64 Mio par processus Traefik |
| Lecteurs de corps simultanés | 1024 par processus Traefik |
| Corps préchargés par client | 4 par adresse IPv4 ou IPv6 /64 ; quota IPv6 /48 quatre fois supérieur |
| Enregistrements de quota client | Au plus 4096 ; entrées inactives supprimées |
| Délai de lecture après inspection | `0` : conserver l’échéance serveur existante ; une valeur positive la remplace explicitement |

Les requêtes sans corps restent inspectées sur les métadonnées sans consommer
le quota de corps. Les en-têtes MIME/Upgrade gRPC ou WebSocket n’exemptent pas
un corps. Les cookies et `Authorization` sont transmis au moteur AppSec de confiance afin
que les règles inspectent ces champs. Garder AppSec privé, protéger son transport
sur les réseaux non fiables et désactiver les logs d’en-têtes sensibles. Les
identifiants de proxy ne sont pas transmis.

Un seul tampon de restitution utilise des blocs de 8 Kio réservés progressivement,
jusqu’à la limite plus un octet de détection. Il est libéré lorsque les écrivains
AppSec et de restitution au backend ont fini de le lire, sans attendre la réponse
applicative. Quatre corps parallèles partagent le quota derrière un NAT/CGNAT
IPv4 ; adapter `crowdsecAppsecMaxConcurrentPerClient` aux envois légitimes en
tenant compte des limites globales.

Par défaut, `crowdsecAppsecReadTimeoutSeconds: 0` conserve les échéances de
lecture Traefik des requêtes acceptées, y compris les plus courtes. Garder un
**délai de lecture fini sur l’entrypoint Traefik**, par exemple 60 secondes,
adapté à la taille des envois et au débit minimal. À toute erreur
d’inspection, Gate expire immédiatement la lecture lorsque cela est pris en
charge : les lecteurs réseau bloqués libèrent places, tampons et quotas clients
sans attendre de nouveaux octets.

Une valeur positive remplace explicitement les échéances du transport. La
première couvre le budget d’inspection ; une requête acceptée reçoit ensuite une
échéance absolue du corps depuis le traitement AppSec après les contrôles IP.
Elle ne redémarre ni après inspection ni par bloc et peut prolonger une échéance
serveur plus courte. `SetReadDeadline` doit être pris en charge, y compris via
`Unwrap`. Sinon les échéances serveur restent en place ; le budget d’inspection
refuse toujours la requête, mais un lecteur enveloppé non interruptible conserve
son allocation bornée jusqu’à la fin réelle de sa lecture. Les échéances serveur
restent nécessaires pour cette limitation.

Le nombre de lecteurs et le budget mémoire sont deux bornes distinctes. Des
clients distribués peuvent encore saturer les lecteurs (256 adresses IPv4 ou
64 allocations IPv6 /48 à quatre corps par client), éventuellement jusqu’au
délai de l’entrypoint. Ces limites bornent les ressources ; elles ne garantissent
pas la disponibilité face à un afflux distribué.

Garder le refus sur les routes sensibles. Déclarer l’inspection partielle pour
des hôtes d’envoi, chemins ancrés et méthodes précis, par exemple :

```yaml
crowdsecAppsecBodyExceptions:
  - host: registry.example.org
    pathRegexp: '^/v2/.*/blobs/uploads(?:/.*)?$'
    methods: [POST, PATCH, PUT]
```

Au plus 32 exceptions sont acceptées. Elles conservent le contrôle IP, les
métadonnées et le préfixe inspecté ; le reste **n’est pas inspecté**. Les réponses
partielles portent `X-Pareflux-Appsec-Inspection: partial` et ne confirment pas
une inspection complète dans le dashboard. `crowdsecAppsecBodyLimitAction: partial`
s’applique à tout le middleware : le réserver aux routes d’envoi dédiées. Une
limite de corps nulle n’inspecte que les métadonnées.
`crowdsecAppsecBodyExcludedContentTypes` vaut `[]` et est ignoré ; il ne contourne
pas l’inspection. Les politiques identiques d’entrypoint et de routeur sont exécutées une fois.

Les exceptions de corps ne contournent pas les règles AppSec sur le type de
contenu. Une politique CRS activée peut encore refuser `application/octet-stream` ;
configurer les types MIME d’envoi acceptés dans les règles AppSec selon l’application.

## Cache et administration

TTL/Redis accélère seulement les consultations live et les captchas. Chaque
configuration utilise un espace Redis versionné distinct ; une éviction Redis
ne retire pas de blocage stream. Le cache TTL local examine au plus 64 positions pour trouver une entrée expirée
avant d’évincer la plus ancienne. Au-delà, un résultat de consultation ou de
captcha encore valide peut être évincé ; les blocages stream actifs restent
dans leur magasin distinct.

Avant de rendre les pannes bloquantes, prévoir si nécessaire une adresse de
gestion vérifiée et précisément limitée dans `clientTrustedIps`. Elle contourne
les bans IP mais reste soumise à AppSec et à sa politique de panne lorsqu’il est activé. `forwardedHeadersTrustedIps` permet
seulement à un véritable proxy HTTP amont de fournir l’identité du visiteur ;
cela n’exempte pas ses visiteurs. Un routeur NAT n’est pas un tel proxy. Ne
jamais approuver indistinctement des réseaux publics.

## Preuves du dashboard et découverte

Le dashboard distingue la connexion à Control, la synchronisation des décisions
et l’inspection AppSec de cette requête. Un ancien moteur sain ne confirme pas
un nouveau moteur. `range_decisions` signé concerne seulement le moteur du menu
privé correspondant : références actives, synchronisation récente, aucune erreur
ni saturation. Copier les options de moteur du middleware de protection réel
dans les instances de navigation.

La découverte exige une clef partagée d’au moins 32 octets et une route privée
d’enregistrement réservée à Control. Les requêtes et réponses sont signées par
HMAC, horodatées et liées à un nonce conservé 120 secondes ; les annonces rejouées ou expirées sont
refusées. Les liens expirent après 90 secondes sans renouvellement même si une
ancienne sonde a réussi. Aucun cookie utilisateur ni identifiant SSO n’est échangé.
Voir la [configuration complète du dashboard](dashboard-menu.FR.md).

## Frontières HTTP et Redis

HTTP en clair expose les clefs LAPI et les clefs AppSec, cookies et
`Authorization` au trajet réseau. Le réserver à un réseau privé isolé et de
confiance ; utiliser TLS vérifié à toute frontière non fiable et ne jamais
exposer ces endpoints publiquement.

Les clients HTTP LAPI et AppSec refusent les redirections ; une autre destination
ne peut recevoir leurs clefs ni valider une inspection. Chaque transport autorise
au maximum 64 connexions actives par destination.

Les consultations live/none respectent l’annulation du visiteur et l’arrêt du
moteur. Les consultations simultanées d’une même IP partagent leur résultat ;
l’annulation d’un visiteur en attente n’arrête pas la consultation d’un autre.
Chaque moteur autorise au maximum 64 consultations distinctes actives ; la
saturation retourne HTTP 503 avec `Retry-After: 1`.
Les erreurs de consultation LAPI utilisent le statut de refus configuré et la
raison `TECHNICAL_ISSUE` ; les décisions réelles gardent la raison `LAPI` et leur
comportement ban/captcha. Le compteur global existant agrège les refus comptés
par Gate, dont les refus techniques LAPI, bans et défis captcha. Il ne ventile
pas les raisons et ne recense pas exhaustivement tous les 408/413/503 du chemin
d’inspection des corps. Si le visiteur annule pendant une
consultation LAPI, celle-ci ne produit ni refus ni marqueur de remédiation et
n’incrémente pas ce compteur. Cette garantie ne couvre pas le traitement
antérieur d’une réponse trouvée en cache. Un timeout HTTP amont
avec un visiteur toujours connecté produit encore un refus technique.

Les réponses Redis exigent CRLF et sont limitées à des lignes de 1024 octets et
des valeurs bulk de 64 Kio. Les réponses invalides ou excessives font échouer la
consultation avant l’allocation de la taille bulk annoncée. La politique de panne
Redis configurée reste applicable.
