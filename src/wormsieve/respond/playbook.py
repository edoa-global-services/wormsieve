"""Incident playbook in the safe order, hunting queries and report drafts. It changes nothing."""

import datetime as dt
import json

from wormsieve.core.models import Confidence, Report
from wormsieve.intel.feed import Feed
from wormsieve.report.formats import escape_markdown

WARNING = (
    "**Ne commencez PAS par révoquer le jeton GitHub.** Certaines variantes effacent le dossier de "
    "l'utilisateur quand le jeton est refusé. D'autres détruisent aussi des fichiers quand elles ne "
    "trouvent plus de jeton : isoler ne suffit donc pas toujours."
)

# The order is deliberate. Do not reorder.
STEPS = (
    (
        "Isoler du réseau",
        (
            "Débrancher la machine (câble et Wi-Fi). Ne pas la redémarrer.",
            "Si possible, copier l'image du disque ou au moins les fichiers précieux, sans rien exécuter.",
            "Arrêter les processus suspects (node, bun, python lancés depuis un projet ou un "
            "dossier temporaire).",
            "Ne pas ouvrir le projet suspect dans un éditeur ou un agent IA : des commandes "
            "peuvent se relancer.",
        ),
    ),
    (
        "Supprimer la persistance",
        (
            "Retirer les hooks d'agents et tâches d'éditeur non voulus (.claude, .vscode, .gemini, .cursor).",
            "Vérifier les hooks git, les tâches planifiées, les services et les fichiers de "
            "démarrage du shell.",
            "Faire ces vérifications pour tous les dépôts présents, pas seulement celui qui a alerté.",
        ),
    ),
    (
        "Changer les accès depuis une machine SAINE",
        (
            "Uniquement après les étapes 1 et 2, et jamais depuis la machine touchée.",
            "Jetons npm et PyPI, clés SSH, clés cloud (AWS, GCP, Azure), Vault, Kubernetes.",
            "Secrets de CI, fichiers .env, mots de passe enregistrés, sessions ouvertes.",
            "Jetons GitHub (personnels, d'application, de CI) en dernier.",
        ),
    ),
    (
        "Nettoyer",
        (
            "Supprimer node_modules et les environnements virtuels, vider les caches des "
            "gestionnaires de paquets.",
            "Revenir à une version saine dans le fichier de verrouillage.",
        ),
    ),
    (
        "Reconstruire",
        (
            "Réinstaller la machine ou le runner à partir d'une source propre.",
            "Réinstaller les dépendances avec les scripts désactivés et le délai sur les versions récentes.",
        ),
    ),
    (
        "Auditer GitHub",
        (
            "Dépôts, branches et workflows inconnus ; branches au format dependabot/github_actions/format/.",
            "Commits signés au nom d'un assistant IA ; clés de déploiement ; runners auto-hébergés.",
            "Journal d'audit de l'organisation ; paquets publiés récemment sous vos comptes.",
        ),
    ),
)


def hunting_queries(feed: Feed) -> str:
    """Sigma and KQL for the domains of the feed. To be checked against your own log schema."""
    domains = sorted({i.value.lower() for i in feed.indicators if i.type == "domain"})
    if not domains:
        return "Aucun domaine dans le flux.\n"
    sigma = "\n".join(f"      - '{d}'" for d in domains)
    kql = ", ".join(json.dumps(d) for d in domains)
    return (
        "Requêtes à vérifier sur le schéma de vos journaux (non testées sur un SIEM réel).\n\n"
        "```yaml\n"
        "title: Résolution d'un domaine du flux WormSieve\n"
        "status: experimental\n"
        "logsource:\n  category: dns_query\n"
        "detection:\n  selection:\n    QueryName|endswith:\n"
        f"{sigma}\n"
        "  condition: selection\n"
        "level: high\n"
        "```\n\n"
        "```kql\n"
        f"let domaines = dynamic([{kql}]);\n"
        "DeviceNetworkEvents\n| where RemoteUrl has_any (domaines)\n"
        "| project Timestamp, DeviceName, InitiatingProcessFileName, "
        "InitiatingProcessCommandLine, RemoteUrl\n"
        "```\n"
    )


def build(report: Report, feed: Feed, today: dt.date) -> str:
    """A Markdown incident file for this report."""
    confirmed = [f for f in report.findings if f.confidence == Confidence.IOC]
    strong = [f for f in report.findings if f.confidence == Confidence.BEHAVIOR]
    if confirmed:
        status = f"{len(confirmed)} indicateur(s) confirmé(s) : traiter comme un incident."
    elif strong:
        status = f"{len(strong)} comportement(s) fort(s), sans indicateur confirmé : vérifier à la main."
    else:
        status = (
            "Aucun indicateur confirmé ni comportement fort. Cela ne prouve pas que la machine est saine."
        )
    lines = [
        f"# Réponse à incident — {today.isoformat()}",
        "",
        status,
        "",
        WARNING,
        "",
        "## Ordre des actions",
        "",
    ]
    for number, (title, actions) in enumerate(STEPS, 1):
        lines += [f"### {number}. {title}", "", *[f"- [ ] {a}" for a in actions], ""]
    lines += ["## Éléments à traiter", ""]
    lines += [
        f"- {escape_markdown(f.path)} : {escape_markdown(f.message)}" for f in [*confirmed, *strong]
    ] or ["- Aucun."]
    lines += ["", "## Recherche dans les journaux", "", hunting_queries(feed)]
    lines += [
        "## Compte rendu pour l'équipe",
        "",
        f"- Date de détection : {today.isoformat()}",
        f"- Constats : {len(confirmed)} confirmé(s), {len(strong)} fort(s)",
        "- Machines et dépôts concernés : [à compléter]",
        "- Accès changés et par qui : [à compléter]",
        "- Ce qui reste inconnu : [à compléter]",
        "",
        "## Message au client (brouillon à relire)",
        "",
        f"Le {today.isoformat()}, nous avons détecté un élément suspect dans la chaîne de développement de "
        "[projet]. Les vérifications sont en cours. À ce stade, [ce qui est établi] ; nous ne savons pas "
        "encore [ce qui ne l'est pas]. Nous vous informerons à nouveau le [date].",
        "",
    ]
    return "\n".join(lines)
