# Comparaison

Ce tableau cite ce que chaque outil dit de lui-même (lu le 2026-12-30). Il ne dit pas ce que les autres
ne font pas : nous ne les avons pas testés.

| Outil | Sa propre description | Source |
|---|---|---|
| OSV-Scanner | « find existing vulnerabilities affecting your project's dependencies » | https://github.com/google/osv-scanner |
| GuardDog | « Identify malicious PyPI and npm packages » | https://github.com/DataDog/guarddog |
| npm audit | « asks for a report of known vulnerabilities » | https://docs.npmjs.com/cli/v12/commands/npm-audit |
| Socket | plateforme de sécurité contre les attaques de chaîne d'approvisionnement (résumé) | https://docs.socket.dev/ |

WormSieve vise en plus : la persistance dans les fichiers d'agents IA et d'éditeurs, l'historique git,
et une procédure d'incident dans un ordre sûr. Il est récent, peu éprouvé et moins complet que des outils
établis : l'utiliser en complément, pas à leur place.
