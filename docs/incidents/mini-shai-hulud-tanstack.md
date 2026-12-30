# Fiche : mini-shai-hulud-tanstack

Générée par `scripts/gen_incidents.py` à partir du flux. La liste est **partielle** : lire les
sources pour la liste complète. Conduite à tenir : `wormsieve response <dossier>`.
Ne pas révoquer le jeton GitHub en premier.

Premier indicateur daté du 2026-05-11.

## Indicateurs

| Id | Type | Valeur | Confiance |
|---|---|---|---|
| IOC-0020 | package | `@tanstack/react-router 1.169.5, 1.169.8` | reported |
| IOC-0021 | package | `@tanstack/router-core 1.169.5, 1.169.8` | reported |
| IOC-0033 | sha256 | `ab4fcadaec49c03278063dd269ea5eef82d24f2124a8e15d7b90f2fa8601266c` | reported |
| IOC-0040 | domain | `git-tanstack[.]com` | reported |
| IOC-0041 | domain | `filev2[.]getsession[.]org` | reported |
| IOC-0042 | domain | `api[.]masscan[.]cloud` | reported |
| IOC-0048 | string | `IfYouRevokeThisTokenItWillWipeTheComputerOfTheOwner` | reported |

## Sources

- https://www.stepsecurity.io/blog/mini-shai-hulud-is-back-a-self-spreading-supply-chain-attack-hits-the-npm-ecosystem
