# AGENTS — PareFlux Traefik Gate

## Scope

These instructions apply to this repository.

## Rules

- License original and derived source under Apache-2.0.
- Preserve upstream attribution and modified-file notices.
- Never add GPL-3.0, AGPL, unknown-license, or unreviewed vendored code.
- Keep the local plugin read-only at runtime.
- Keep persistent decisions in CrowdSec LAPI, not in the plugin cache.
- Treat the network peer address separately from forwarded identity headers.
- Verify every release with native Go tests and real Traefik/Yaegi tests.
- Keep English and French documentation synchronized.
- Apply the workspace bilingual file/function comment standard to new code.

## Local working notes / Notes de travail locales

FR : Les notes privées et copies avant révision sont indexées dans
[les notes locales](.local/documentation/INDEX_NOTES_LOCALES.md), ignorées par Git.
Les consulter seulement si utiles ; leur absence ne bloque pas le travail générique.
Ne jamais en recopier le contenu dans les guides suivis ni dans une image publiée.

EN: Private notes and pre-edit copies are indexed in
[local notes](.local/documentation/INDEX_NOTES_LOCALES.md), ignored by Git.
Read them only when useful; their absence does not block generic work.
Never copy their contents into tracked guides or published images.
