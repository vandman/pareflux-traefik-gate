<!-- FR: Décrit les composants actuels de protection. EN: Describes current protection components. Called by: installation guide; Calls: runtime reference. -->
# Architecture de PareFlux Gate

[Installation](../LISEZMOI.md) · [English](architecture.EN.md)

Gate s’exécute dans Traefik. CrowdSec est un service distinct et nécessaire :
son API locale (LAPI) fournit les consignes de blocage. La fonction AppSec de
CrowdSec examine les requêtes en option. La console PareFlux Control reste
facultative et ne relaie pas les appels de protection.

## Composants et échanges

```mermaid
flowchart TB
    client["Visiteur"] --> gate
    subgraph traefik["Traefik"]
        gate["PareFlux Gate"]
        store["Décisions IP/plages stream/alone"]
        ttl["Cache temporaire live/captcha"]
        gate <--> store
        gate <--> ttl
    end
    lapi["CrowdSec LAPI :8080"] -->|"Synchronisation stream"| store
    gate <-->|"live / none"| lapi
    gate <-->|"Inspection facultative"| appsec["CrowdSec AppSec :7422"]
    gate --> backend["Application protégée"]
    ttl <-.-> redis["Redis — facultatif"]
    control["PareFlux Control — console facultative"] -.-> lapi
```

Le mode `alone` remplit le même magasin depuis l’API centrale CrowdSec, pas depuis
LAPI. Il exige des identifiants et un accès au flux ; il ne contient pas les
blocages locaux. LAPI, AppSec et Redis doivent être joignables par Traefik sur
un réseau privé, sans port publié sur Internet. Gate utilise une clef dédiée
montée en lecture seule dans Traefik. Gate n’a pas son propre processus ni de
port d’écoute distinct.

## Moteurs et stockage

Les routes ayant les mêmes options de moteur CrowdSec résolues partagent un
moteur, ses tâches de synchronisation et son cache. Une autre adresse, une
rotation de clef ou un changement de certificat crée un moteur distinct. Le
moteur effectue une première synchronisation avant d’annoncer un état sain ;
la libération du dernier contexte arrête ses tâches.

Le magasin stream/alone conserve les décisions par identifiant et préfixe IPv4
ou IPv6. Un blocage actif n’est pas évincé pour faire de la place. Le cache TTL
local ou Redis conserve les résultats temporaires live et captcha ; il ne peut
pas supprimer les blocages stream. Les décisions persistantes restent dans la
base CrowdSec, pas dans Gate. Après redémarrage, Gate recharge les décisions.

## Parcours d’une requête

1. Traefik appelle Gate lorsqu’il est attaché au routeur ou à l’entrypoint.
2. Gate utilise l’IP du pair réseau ; un en-tête transféré n’est accepté que
   depuis un proxy explicitement approuvé. Un client exempté par
   `clientTrustedIps` contourne seulement les bans IP ; AppSec continue à inspecter
   ses requêtes lorsqu’il est activé.
3. En `stream`/`alone`, Gate cherche l’IP et les plages correspondantes dans son
   magasin. En `live`, il consulte le cache puis LAPI si nécessaire ; `none`
   interroge LAPI à chaque requête. `appsec` ne consulte pas les décisions IP.
4. Un blocage est prioritaire sur un captcha, même avec des plages superposées.
   Les erreurs de synchronisation suivent la politique configurée.
5. Si AppSec est activé, Gate lui transmet les métadonnées et le corps limité,
   avec les cookies et `Authorization` pour le moteur d’inspection de confiance.
   Une requête sans corps reste inspectée.
6. Si les contrôles l’autorisent, Traefik transmet la requête à l’application.

## Pannes et limites

Les instantanés stream sont complets à chaque interrogation : cela évite de
perdre des changements pendant un rechargement, au prix d’un transfert plus
important que des mises à jour incrémentales. L’intervalle par défaut est de
60 secondes ; le raccourcir augmente le travail de CrowdSec et de Traefik.

Les blocages connus non expirés restent appliqués pendant une panne. Les
clients inconnus sont refusés après le seuil d’échecs et la grâce, par défaut.
Une vraie saturation du magasin les refuse immédiatement. AppSec applique sa
propre politique, sans grâce pour les expirations d’inspection.

Les réponses live sans ban sont conservées 60 secondes par défaut ; les
bans/captchas pendant le minimum du TTL configuré et de leur durée restante.
Aucune invalidation n’est poussée. Une absence du cache live et toute consultation
none dépendent de la latence LAPI et sont refusées en cas d’erreur ; stream demande
la mémoire des instantanés complets. Les options de panne/AppSec participent à
l’empreinte moteur : des politiques distinctes peuvent doubler les interrogations.
Un routeur ne peut pas assouplir les décisions de sécurité plus strictes de son
entrypoint ; les échéances de lecture du transport sont traitées séparément ci-dessous.

AppSec inspecte par défaut un préfixe de 1 Mio et refuse les corps excessifs avec
HTTP 413 ; l’inspection partielle explicite laisse le reste non inspecté. Lecture
et inspection partagent 3 secondes. Les requêtes acceptées conservent par défaut
les échéances serveur (`crowdsecAppsecReadTimeoutSeconds: 0`). Une valeur positive
les remplace explicitement par une échéance absolue depuis le traitement AppSec
après contrôles IP. Une inspection expirée interrompt les lectures bloquées si
`SetReadDeadline` est pris en charge ; sinon les échéances serveur restent nécessaires.

Voir les [limites et politiques précises](security-runtime.FR.md), la
[référence des options](configuration.FR.md) et la
[navigation facultative du dashboard](dashboard-menu.FR.md). Les journaux
Traefik peuvent alimenter la détection CrowdSec après configuration d’une
acquisition ; les réponses déjà bloquées doivent être distinguées au moyen du
marqueur de remédiation pour éviter une boucle de détection.
