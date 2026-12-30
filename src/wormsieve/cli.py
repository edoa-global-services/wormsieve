"""Command line. Read-only by default: a new report file is only created where you ask for it."""

import argparse
import asyncio
import datetime as dt
import io
import os
import re
import sys
from pathlib import Path

from wormsieve.core import engine
from wormsieve.core.models import Confidence, Finding, Report
from wormsieve.core.parsing import ParseError, as_dict, load_json
from wormsieve.core.redact import neutralize
from wormsieve.detect import provenance
from wormsieve.guard import config_doctor, precommit, registry, tools, wrapper
from wormsieve.guard.policy import Policy, PolicyError, load_policy
from wormsieve.intel import update
from wormsieve.intel.feed import Feed, FeedError
from wormsieve.mcp import server
from wormsieve.report import formats
from wormsieve.respond import playbook, watch
from wormsieve.score import scoring

_PACKAGE_NAME = re.compile(r"(?:@[a-z0-9~-][a-z0-9._~-]*/)?[a-z0-9~-][a-z0-9._~-]*", re.I)


def say(text: str) -> None:
    sys.stdout.write(neutralize(text) + "\n")


def show(findings: list[Finding], limit: int = 200) -> None:
    for finding in findings[:limit]:
        say(formats.line(finding))
    if len(findings) > limit:
        say(f"… et {len(findings) - limit} autres constats")


def ask(question: str) -> bool:
    """Only a person at a terminal can confirm."""
    if not sys.stdin.isatty():
        return False
    return input(f"{neutralize(question)} [taper oui] ").strip().lower() == "oui"


def current_feed() -> Feed:
    feed, warning = update.active_feed()
    if warning:
        sys.stderr.write(neutralize(warning) + "\n")
    return feed


def write_new(path: Path, data: bytes) -> None:
    """Create the file the user asked for. An existing file is never replaced."""
    with path.open("xb") as handle:
        handle.write(data)


def emit(data: bytes, output: Path | None) -> None:
    if output:
        write_new(output, data)
        say(f"Écrit : {output}")
    else:
        sys.stdout.write(data.decode("utf-8", "replace"))


def failed(report: Report, threshold: str) -> bool:
    if threshold == "never":
        return False
    levels = list(Confidence)  # strongest first
    return any(levels.index(f.confidence) <= levels.index(Confidence(threshold)) for f in report.findings)


def run_scan(path: Path, *, history: bool = True, baseline: Path | None = None) -> Report:
    report = asyncio.run(engine.scan_repository(path.resolve(), current_feed(), history=history))
    report = report.normalized()
    if baseline:
        report = watch.new_only(report, baseline.read_text(encoding="utf-8"))
    return report


def _scan_options(command: argparse.ArgumentParser) -> None:
    command.add_argument("path", type=Path, nargs="?", default=Path("."))
    command.add_argument("--no-history", action="store_true", help="ne pas lire l'historique git")
    command.add_argument("--baseline", type=Path, help="ne montrer que les constats nouveaux")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wormsieve", description="Défense de la chaîne d'approvisionnement."
    )
    commands = parser.add_subparsers(dest="command", required=True, metavar="commande")
    for name, default, text in (
        ("scan", "console", "analyser un dossier (lecture seule)"),
        ("ci", "sarif", "analyser pour une chaîne d'intégration"),
    ):
        command = commands.add_parser(name, help=text)
        _scan_options(command)
        command.add_argument("--format", choices=formats.FORMATS, default=default)
        command.add_argument("--output", type=Path, required=name == "ci", help="fichier à créer")
        command.add_argument(
            "--fail-on", choices=["ioc", "behavior", "heuristic", "never"], default="behavior"
        )
    report = commands.add_parser("report", help="convertir un rapport JSON enregistré")
    report.add_argument("source", type=Path)
    report.add_argument(
        "--format", choices=[f for f in formats.FORMATS if f != "cyclonedx"], default="markdown"
    )
    report.add_argument("--output", type=Path)
    base = commands.add_parser("baseline", help="enregistrer les constats actuels comme référence")
    _scan_options(base)
    base.add_argument("--output", type=Path, required=True)
    response = commands.add_parser("response", help="procédure d'incident pour ce dossier")
    _scan_options(response)
    response.add_argument("--output", type=Path)
    watching = commands.add_parser("watch", help="signaler les nouveaux constats")
    _scan_options(watching)
    watching.add_argument("--webhook-env", help="variable d'environnement contenant l'adresse d'alerte")
    explain = commands.add_parser("explain", help="expliquer une règle")
    explain.add_argument("rule")
    check = commands.add_parser("check", help="examiner une version npm (contacte le registre)")
    check.add_argument("package", help="nom@version")
    intel = commands.add_parser("intel", help="flux d'indicateurs")
    intel.add_argument("action", choices=["status", "update"])
    intel.add_argument("--from", dest="source", help="fichier ou adresse https du flux")
    intel.add_argument("--signature", help="fichier ou adresse https de la signature")
    intel.add_argument("--public-key", help="clé publique du mainteneur (base64)")
    intel.add_argument("--apply", action="store_true")
    mcp = commands.add_parser("mcp", help="serveur MCP en lecture seule")
    mcp.add_argument("--root", type=Path, default=Path("."), help="seul dossier que le serveur peut lire")
    npm = commands.add_parser(
        "npm", aliases=["guard"], help="installer avec contrôle (simulation par défaut)"
    )
    npm.add_argument("--apply", action="store_true", help="installer réellement, après confirmation")
    npm.add_argument("--audit", action="store_true", help="journaliser sans bloquer")
    npm.add_argument("--policy", type=Path, help="fichier de politique choisi par vous")
    npm.add_argument("npm_args", nargs=argparse.REMAINDER, help="install, add ou ci")
    doctor = commands.add_parser("doctor", help="vérifier les réglages (ne modifie rien)")
    doctor.add_argument("project", type=Path, nargs="?", default=Path("."))
    hook = commands.add_parser("hook", help="hook git pre-commit")
    hook.add_argument("action", choices=["run", "install"])
    hook.add_argument("--apply", action="store_true")
    return parser


def _npm(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy) if args.policy else Policy()
    outcome = wrapper.guard_npm(
        Path.cwd(),
        args.npm_args,
        current_feed(),
        policy=policy,
        apply=args.apply,
        enforce=not args.audit,
        confirm=ask,
    )
    show(outcome.findings)
    for note in outcome.notes:
        say(note)
    return 1 if outcome.exit_code else 0


def _doctor(args: argparse.Namespace) -> int:
    project = args.project.resolve()
    versions = {m: tools.tool_version(m, project) for m in config_doctor.detect_managers(project)}
    advice, problems = config_doctor.diagnose(project, versions)
    for item in advice:
        proposal = f"proposé : {item.suggestion}" if item.suggestion else "aucune proposition"
        say(f"{item.manager} · {item.setting} (actuel : {item.current}) -> {proposal}. {item.note}".rstrip())
    for problem in problems:
        say(f"Non vérifié : {problem}")
    if not advice and not problems:
        say("Aucun réglage à signaler parmi ceux que l'outil connaît.")
    return 1 if advice or problems else 0


def _hook(args: argparse.Namespace) -> int:
    root = Path.cwd()
    if args.action == "install":
        if not args.apply:
            say("Simulation : créerait .git/hooks/pre-commit (ajouter --apply).")
            return 0
        say(f"Écrit : {precommit.install(root, confirmed=ask('Installer le hook pre-commit ?'))}")
        return 0
    findings = precommit.check_staged(root)
    show(findings)
    if findings:
        say("Commit bloqué. Vérifier ces fichiers avant de continuer.")
    return 1 if findings else 0


def _scan(args: argparse.Namespace) -> int:
    report = run_scan(args.path, history=not args.no_history, baseline=args.baseline)
    packages = formats.components(args.path.resolve()) if args.format == "cyclonedx" else []
    emit(formats.render(report, args.format, packages), args.output)
    if args.output:
        repo = scoring.score(report.findings)[0]
        say(
            f"{len(report.findings)} constat(s), score {repo.value} sur 100, "
            f"{len(report.skipped)} élément(s) non analysé(s)."
        )
    return 1 if failed(report, args.fail_on) else 0


def _report(args: argparse.Namespace) -> int:
    report = formats.from_json(args.source.read_text(encoding="utf-8"))
    emit(formats.render(report, args.format), args.output)
    return 0


def _baseline(args: argparse.Namespace) -> int:
    report = run_scan(args.path, history=not args.no_history, baseline=args.baseline)
    write_new(args.output, watch.baseline(report).encode())
    say(f"Référence écrite : {args.output} ({len(report.findings)} constat(s)). La relire avant de s'y fier.")
    return 0


def _response(args: argparse.Namespace) -> int:
    report = run_scan(args.path, history=not args.no_history, baseline=args.baseline)
    emit(playbook.build(report, current_feed(), dt.date.today()).encode(), args.output)
    return 0


def _watch(args: argparse.Namespace) -> int:
    url = os.environ.get(args.webhook_env or "", "")
    if args.webhook_env and not url.startswith("https://"):
        say(f"Refusé : la variable {args.webhook_env} ne contient pas d'adresse https.")
        return 2
    report = run_scan(args.path, history=not args.no_history, baseline=args.baseline)
    show(report.findings)
    if report.findings and url:
        try:
            watch.send(url, watch.message(report, args.path.resolve().name))
        except OSError as error:  # the address is a secret: it is never printed
            say(f"Alerte NON envoyée ({type(error).__name__}).")
            return 2
        say("Alerte envoyée (niveau, règle et chemin de chaque constat).")
    say(f"{len(report.findings)} constat(s) nouveau(x).")
    return 1 if report.findings else 0


def _explain(args: argparse.Namespace) -> int:
    rule = formats.load_catalog().get(args.rule.upper())
    if not rule:
        say(f"Règle inconnue : {args.rule}")
        return 2
    say(f"{rule['id']} — {rule['title']}")
    say(f"Niveau au mieux : {formats.LABELS[rule['confidence']]}")
    say(f"Faux positifs / réserves : {rule['false_positives']}")
    say("Source vérifiée : " + ("oui" if rule["status"] == "sourced" else "non, à vérifier"))
    return 0


def _check(args: argparse.Namespace) -> int:
    name, _, version = args.package.rpartition("@")
    if not name or not version or not _PACKAGE_NAME.fullmatch(name):
        say("Refusé : écrire le paquet sous la forme nom@version.")
        return 2
    say(f"Demande au registre public npm : {name}")
    try:
        packument = load_json(
            registry.https_fetch(f"{registry.NPM_REGISTRY}/{name.replace('/', '%2F')}").decode()
        )
    except (OSError, UnicodeDecodeError) as error:
        say(f"Non vérifié : registre illisible ({type(error).__name__}).")
        return 2
    if version not in as_dict(as_dict(packument).get("versions")):
        say("Non vérifié : version absente du registre (retirée ?).")
        return 2
    findings = registry.evaluate(name, version, packument, current_feed(), Policy(), dt.datetime.now(dt.UTC))
    findings += provenance.analyze(name, version, packument)
    show(findings)
    say(f"{len(findings)} constat(s).")
    say("Signature et provenance non vérifiées ici : voir npm audit signatures.")
    return 1 if registry.blocks(findings) else 0


def _read_source(source: str) -> bytes:
    if source.startswith("https://"):
        return registry.https_fetch(source, 5 * 1024 * 1024)
    return Path(source).read_bytes()


def _intel(args: argparse.Namespace) -> int:
    if args.action == "status":
        feed = current_feed()
        stale = sum(i.stale(dt.date.today()) for i in feed.indicators)
        say(
            f"Flux n° {feed.sequence} du {feed.generated} : {len(feed.indicators)} indicateurs, "
            f"{stale} à réévaluer. Couverture PARTIELLE."
        )
        return 0
    if not (args.source and args.signature and args.public_key):
        say("Refusé : --from, --signature et --public-key sont obligatoires.")
        return 2
    data, signature = _read_source(args.source), _read_source(args.signature).decode("ascii", "replace")
    feed = update.check(data, signature, args.public_key)
    say(f"Signature valide : flux n° {feed.sequence}, {len(feed.indicators)} indicateurs.")
    if not args.apply:
        say("Simulation : rien n'est installé (ajouter --apply).")
        return 0
    if not ask(f"Installer ce flux dans {update.user_folder()} ?"):
        say("Non installé.")
        return 2
    say(f"Installé dans {update.install(data, signature, args.public_key)}")
    return 0


def _mcp(args: argparse.Namespace) -> int:
    server.serve(args.root.resolve(), current_feed())
    return 0


def main(argv: list[str] | None = None) -> int:
    if isinstance(sys.stdout, io.TextIOWrapper):
        sys.stdout.reconfigure(errors="replace")  # old Windows consoles cannot show every character
    args = build_parser().parse_args(argv)
    handlers = {
        "npm": _npm,
        "guard": _npm,
        "doctor": _doctor,
        "hook": _hook,
        "scan": _scan,
        "ci": _scan,
        "report": _report,
        "baseline": _baseline,
        "response": _response,
        "watch": _watch,
        "explain": _explain,
        "check": _check,
        "intel": _intel,
        "mcp": _mcp,
    }
    try:
        return handlers[args.command](args)
    except (wrapper.Refused, PolicyError, precommit.HookError, FeedError, ParseError) as error:
        say(f"Refusé : {error}")
        return 2
    except FileExistsError as error:
        say(f"Refusé : le fichier existe déjà et n'est pas remplacé ({error.filename}).")
        return 2
    except OSError as error:
        say(f"Erreur : {type(error).__name__} ({error.filename or error.strerror or 'réseau'}).")
        return 2


if __name__ == "__main__":
    sys.exit(main())
