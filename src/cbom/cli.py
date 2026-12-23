"""Command line: discover candidate targets, scan the approved ones, export the CBOM, write the client report."""
import argparse
import signal
import sqlite3
import sys
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime
from functools import partial
from pathlib import Path

from cbom.collectors.dane import DaneCollector
from cbom.collectors.dkim import DkimCollector
from cbom.collectors.dnssec import DnssecCollector
from cbom.collectors.mailpolicy import MailPolicyCollector
from cbom.collectors.mtasts import MtaStsCollector
from cbom.collectors.ssh import SshCollector
from cbom.collectors.tls import TlsCollector
from cbom.core.collector import Collector, CollectorContext, kinds_of
from cbom.core.model import Observation
from cbom.core.pacing import AddressLocks, Pacer, ScanSettings
from cbom.core.runner import run_scan
from cbom.core.scope import (
    ScopeGuard, Target, TargetsFileError, is_public_suffix, is_valid_host, normalize_host, parse_targets_file)
from cbom.core.store import ObservationStore, RunInfo, RunState, RunStatus
from cbom.discover import discover, render_targets_file
from cbom.export.cyclonedx import build_bom, to_json
from cbom.export.validate import CbomValidationError
from cbom.net.crtsh import fetch_ct_names
from cbom.net.dns import DnsPythonResolver, ResolverConfigurationError
from cbom.net.mtasts import fetch_mta_sts_policy
from cbom.output import OutputError, is_special, output_error, path_error, remove_output, write_output
from cbom.report import data
from cbom.report.html import render
from cbom.report.model import Report, build_report
from cbom.report.rules import Level

EXIT_USAGE = 1
EXIT_INPUT = 2
EXIT_INTERRUPTED = 130  # 128 + SIGINT
EXIT_TERMINATED = 143  # 128 + SIGTERM


def build_collectors(settings: ScanSettings, scope: Sequence[str] = ()) -> list[Collector]:
    r = DnsPythonResolver(timeout_s=settings.network_timeout_s)
    return [
        TlsCollector(),
        MailPolicyCollector(r),
        DnssecCollector(r),
        DkimCollector(r),
        DaneCollector(r, scope),
        MtaStsCollector(r, partial(fetch_mta_sts_policy, allow_private=settings.allow_private)),
        SshCollector(),
    ]


def _now() -> datetime:
    return datetime.now(UTC)


def _write_cbom(observations: Sequence[Observation], run: RunInfo, state: RunState, output: Path) -> str:
    """Write the CBOM; return the summary line. Counts are stored observations, unfinished targets come apart."""
    write_output(output, to_json(build_bom(observations, run, state)))
    gaps = _gaps_text(sum(not o.determined for o in observations), sum(bool(o.partial_gaps) for o in observations))
    missing = f", {len(state.missing)} targets not completed" if state.missing else ""
    return f"{len(observations)} observations ({gaps}){missing} -> {output}"


def _write_report(observations: Sequence[Observation], run: RunInfo, state: RunState, output: Path) -> str:
    report = build_report(observations, run, state)
    write_output(output, render(report))
    return _findings_summary(report, output)


def _write_findings(as_csv: bool, observations: Sequence[Observation], run: RunInfo, state: RunState,
                    output: Path) -> str:
    report = build_report(observations, run, state)
    write_output(output, data.to_csv(report) if as_csv else data.to_json(report, run))
    return _findings_summary(report, output)


def _findings_summary(report: Report, output: Path) -> str:
    counts = dict(report.counts)
    unverified = sum(c.unverified for c in report.coverage)
    return (f"{len(report.findings)} findings ({counts[Level.HIGH]} high, {counts[Level.MEDIUM]} medium, "
            f"{counts[Level.INFO]} info), {unverified} not verified -> {output}")


def _print_summary(summary: str, output: Path) -> None:
    """On stdout, unless the document itself went there or to another stream: it must stay clean."""
    print(summary, file=sys.stderr if is_special(output) else sys.stdout)


def _gaps_text(undetermined: int, partial: int) -> str:
    return f"{undetermined} undetermined" + (f", {partial} partial" if partial else "")


def _targets_done(state: RunState) -> str:
    return f"{state.planned - len(state.missing)}/{state.planned} targets completed"


class _Terminated(KeyboardInterrupt):
    """SIGTERM, handled like Ctrl-C."""


@contextmanager
def _sigterm_interrupts() -> Iterator[None]:
    """Raise _Terminated on the first SIGTERM; a second one kills, like a second Ctrl-C."""
    def terminate(signum, frame):
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        raise _Terminated
    previous = signal.signal(signal.SIGTERM, terminate)
    try:
        yield
    finally:
        signal.signal(signal.SIGTERM, previous)


def _discover(args: argparse.Namespace) -> int:
    for domain in args.domains:
        if not is_valid_host(normalize_host(domain)):
            print(f"error: invalid domain '{domain}'", file=sys.stderr)
            return EXIT_INPUT
        if is_public_suffix(normalize_host(domain)):
            print(f"error: '{domain}' is a public suffix, shared by unrelated owners: give the domains of the client",
                  file=sys.stderr)
            return EXIT_INPUT
    if (message := output_error(args.output)):
        print(message, file=sys.stderr)
        return EXIT_INPUT
    if args.output.exists() and not args.force:
        print(f"error: {args.output} already exists (use --force to overwrite)", file=sys.stderr)
        return EXIT_USAGE
    result = discover(
        args.domains,
        resolver=DnsPythonResolver(timeout_s=5.0),
        ct_lookup=lambda d: fetch_ct_names(d),
        include_subdomains=not args.no_subdomains,
    )
    for warning in result.warnings:
        print(f"warning: {warning}", file=sys.stderr)
    write_output(args.output, render_targets_file(result, _now()))
    proposed = sum(c.proposed for c in result.candidates)
    print(f"{proposed} proposed targets -> {args.output}")
    return 0


def _scan(args: argparse.Namespace) -> int:
    if (message := path_error("database", args.db) or output_error(args.output, args.targets, args.db)):
        print(message, file=sys.stderr)
        return EXIT_INPUT
    settings = _settings(args)
    try:
        text = args.targets.read_text(encoding="utf-8")
    except OSError as err:
        print(f"error: cannot read {args.targets}: {err}", file=sys.stderr)
        return EXIT_USAGE
    except UnicodeDecodeError:
        print(f"error: {args.targets} is not a UTF-8 text file", file=sys.stderr)
        return EXIT_INPUT
    try:
        targets_file = parse_targets_file(text, kinds=kinds_of(build_collectors(settings)))
    except TargetsFileError as err:
        print(f"{args.targets.name}: {err}", file=sys.stderr)
        return EXIT_INPUT
    if not targets_file.targets:
        print(f"{args.targets.name}: no approved targets", file=sys.stderr)
        return EXIT_INPUT
    collectors = build_collectors(settings, targets_file.scope)
    store = ObservationStore(args.db)
    try:
        store.lock_for_scan(resume=False)
        run = store.start_run(text, _now(), [target.uri for target in targets_file.targets])
        summary, code = _collect(args, store, run, targets_file.targets, targets_file.targets, collectors, settings)
    finally:
        store.close()
    _print_summary(summary, args.output)
    return code


def _resume(args: argparse.Namespace) -> int:
    """Scan the targets a stopped run did not complete, under the same run id. The approved targets are those stored
    with the run, and today's rules on scopes apply to them."""
    if (message := output_error(args.output, args.db)):
        print(message, file=sys.stderr)
        return EXIT_INPUT
    if not args.db.is_file():
        print(f"no such database: {args.db}", file=sys.stderr)
        return EXIT_USAGE
    settings = _settings(args)
    kinds = kinds_of(build_collectors(settings))
    store = ObservationStore(args.db)
    try:
        store.lock_for_scan(resume=True)
        run = _stored_run(store, args)
        if run is None:
            return EXIT_USAGE
        state = store.run_state(run.run_id)
        if state.status is not RunStatus.INCOMPLETE:
            why = "it is complete" if state.status is RunStatus.COMPLETE else "its planned targets were not recorded"
            print(f"run {run.run_id} cannot be resumed: {why}", file=sys.stderr)
            return EXIT_USAGE
        try:
            targets_file = parse_targets_file(run.targets_text, kinds=kinds)
        except TargetsFileError as err:
            print(f"run {run.run_id} cannot be resumed: {err}", file=sys.stderr)
            return EXIT_INPUT
        print(f"resuming run {run.run_id}: {_targets_done(state)}", file=sys.stderr, flush=True)
        missing = set(state.missing)
        targets = [target for target in targets_file.targets if target.uri in missing]
        store.restart_missing(run.run_id, _now())
        if not targets:  # stopped between the last target and the end of the run
            store.finish_run(run.run_id, _now())
        summary, code = _collect(args, store, run, targets, targets_file.targets,
                                 build_collectors(settings, targets_file.scope), settings)
    finally:
        store.close()
    _print_summary(summary, args.output)
    return code


def _settings(args: argparse.Namespace) -> ScanSettings:
    return ScanSettings(interval_s=args.interval, network_timeout_s=args.timeout, allow_private=args.allow_private,
                        target_timeout_s=args.target_timeout)


def _collect(args: argparse.Namespace, store: ObservationStore, run: RunInfo, targets: Sequence[Target],
             approved: Sequence[Target], collectors: Sequence[Collector],
             settings: ScanSettings) -> tuple[str, int]:
    """Scan `targets`, write the CBOM of the whole run; return its summary and the exit code. `approved` has the
    targets already completed as well: the check of a domain may depend on them."""
    ctx = CollectorContext(ScopeGuard(approved), settings, _now, AddressLocks())
    with _sigterm_interrupts():
        try:
            # If this scan is killed, the CBOM of a previous one must not pass for its result.
            remove_output(args.output)
            run_scan(targets, collectors, store, run.run_id, ctx, Pacer(settings.interval_s),
                     progress=_print_progress, jobs=args.jobs)
            return _write_cbom(store.observations(run.run_id), run, store.run_state(run.run_id), args.output), 0
        except KeyboardInterrupt as stop:
            # What was collected is kept and the CBOM names what is missing. A second signal is not caught.
            signal.signal(signal.SIGTERM, signal.SIG_DFL)
            code = EXIT_TERMINATED if isinstance(stop, _Terminated) else EXIT_INTERRUPTED
            state = store.run_state(run.run_id)
            if state.status is RunStatus.INCOMPLETE and not state.missing:
                # Stopped between the last target and the end of the run: nothing is missing.
                store.finish_run(run.run_id, _now())
                state = store.run_state(run.run_id)
            print(f"scan interrupted: {_targets_done(state)}", file=sys.stderr, flush=True)
            return _write_cbom(store.observations(run.run_id), run, state, args.output), code


def _print_progress(index: int, total: int, target, undetermined: int, partial: int) -> None:
    state = _gaps_text(undetermined, partial) if undetermined or partial else "ok"
    print(f"[{index}/{total}] {target.uri} {state}", file=sys.stderr, flush=True)


def _export(args: argparse.Namespace) -> int:
    return _from_stored_run(args, _write_cbom)


def _report(args: argparse.Namespace) -> int:
    return _from_stored_run(args, _write_report)


def _findings(args: argparse.Namespace) -> int:
    as_csv = args.format == "csv" or args.format is None and args.output.suffix.lower() == ".csv"
    return _from_stored_run(args, partial(_write_findings, as_csv))


def _runs(args: argparse.Namespace) -> int:
    if not args.db.is_file():
        print(f"no such database: {args.db}", file=sys.stderr)
        return EXIT_USAGE
    store = ObservationStore.open_read_only(args.db)
    try:
        runs = [(run, store.run_state(run.run_id)) for run in reversed(store.runs())]
    finally:
        store.close()
    if not runs:
        print(f"no scan run in {args.db}", file=sys.stderr)
        return EXIT_USAGE
    for run, state in runs:
        done = "targets not recorded" if state.status is RunStatus.UNKNOWN else _targets_done(state)
        print(f"{run.run_id}  {run.started_at.astimezone(UTC):%Y-%m-%d %H:%M:%S} UTC  {state.status:<10}  {done}")
    return 0


def _stored_run(store: ObservationStore, args: argparse.Namespace) -> RunInfo | None:
    """The run the command asks for, the latest by default; None once the reason is printed."""
    if args.run is None:
        run = store.latest_run()
        if run is None:
            print(f"no scan run in {args.db}", file=sys.stderr)
    else:
        run = next((r for r in store.runs() if r.run_id == args.run), None)
        if run is None:
            print(f"unknown run {args.run} in {args.db}", file=sys.stderr)
    return run


def _from_stored_run(args: argparse.Namespace,
                     write: Callable[[Sequence[Observation], RunInfo, RunState, Path], str]) -> int:
    """Load one stored run, read-only, and write what `write` makes of it; never scans."""
    if (message := output_error(args.output, args.db)):
        print(message, file=sys.stderr)
        return EXIT_INPUT
    if not args.db.is_file():
        print(f"no such database: {args.db}", file=sys.stderr)
        return EXIT_USAGE
    store = ObservationStore.open_read_only(args.db)
    try:
        run = _stored_run(store, args)
        if run is None:
            return EXIT_USAGE
        observations, state = store.observations(run.run_id), store.run_state(run.run_id)
    finally:
        store.close()  # before the slow part: a scan in progress waits for this
    if state.status is RunStatus.INCOMPLETE:
        print(f"warning: run {run.run_id} is incomplete: {_targets_done(state)}", file=sys.stderr)
    elif state.status is RunStatus.UNKNOWN:
        print(f"warning: run {run.run_id} has no completion record: targets may be missing", file=sys.stderr)
    _print_summary(write(observations, run, state, args.output), args.output)
    return 0


def _between(number: type[int] | type[float], low: int, high: int) -> Callable[[str], float]:
    def parse(text: str) -> float:
        try:
            value = number(text)
        except ValueError:
            value = None
        if value is None or not low <= value <= high:  # nan fails every comparison
            kind = "a whole number" if number is int else "a number"
            raise argparse.ArgumentTypeError(f"must be {kind} between {low} and {high}, not '{text}'")
        return value
    return parse


def _add_scan_options(p: argparse.ArgumentParser) -> None:
    p.add_argument("--jobs", type=_between(int, 1, 32), default=1,
                   help="targets scanned at the same time, never two on one address, 1 to 32 (default 1)")
    p.add_argument("--interval", type=_between(float, 0, 3600), default=2.0,
                   help="seconds between the starts of two targets, 0 to 3600 (default 2)")
    p.add_argument("--timeout", type=_between(int, 1, 300), default=5,
                   help="network timeout in seconds, 1 to 300 (default 5)")
    p.add_argument("--target-timeout", type=_between(int, 10, 86400), default=900,
                   help="time limit in seconds for one TLS, SMTP or IMAP target, 10 to 86400 (default 900)")
    p.add_argument("--allow-private", action="store_true",
                   help="also scan names that lead to private, loopback or reserved addresses")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="cbom", description="Cryptographic inventory (CycloneDX 1.6 CBOM).")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("discover", help="write a candidate targets file for review")
    p.add_argument("domains", nargs="+", metavar="DOMAIN")
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--no-subdomains", action="store_true", help="skip Certificate Transparency lookup")
    p.add_argument("--force", action="store_true", help="overwrite an existing output file")
    p.set_defaults(func=_discover)

    p = sub.add_parser("scan", help="scan the targets listed in a reviewed file")
    p.add_argument("targets", type=Path, metavar="TARGETS_FILE")
    p.add_argument("--db", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    _add_scan_options(p)
    p.set_defaults(func=_scan)

    p = sub.add_parser("resume", help="scan the targets a stopped run did not complete")
    p.add_argument("--db", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--run", metavar="RUN_ID")
    _add_scan_options(p)
    p.set_defaults(func=_resume)

    p = sub.add_parser("export", help="regenerate the CBOM from stored observations")
    p.add_argument("--db", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--run", metavar="RUN_ID")
    p.set_defaults(func=_export)

    p = sub.add_parser("report", help="write the client report (one HTML file) from stored observations")
    p.add_argument("--db", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--run", metavar="RUN_ID")
    p.set_defaults(func=_report)

    p = sub.add_parser("findings", help="write the findings of the report as JSON or CSV")
    p.add_argument("--db", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--format", choices=("json", "csv"), help="default: csv for an output named *.csv, json otherwise")
    p.add_argument("--run", metavar="RUN_ID")
    p.set_defaults(func=_findings)

    p = sub.add_parser("runs", help="list the scan runs of a database, the latest first")
    p.add_argument("--db", type=Path, required=True)
    p.set_defaults(func=_runs)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        return args.func(args)
    except sqlite3.Error as err:
        print(f"error: database {args.db}: {err}", file=sys.stderr)
        return EXIT_USAGE
    except CbomValidationError as err:
        print(f"error: the CBOM of {args.db} does not conform to CycloneDX 1.6 and was not written: {err}",
              file=sys.stderr)
        return EXIT_USAGE
    except (OutputError, ResolverConfigurationError) as err:
        print(f"error: {err}", file=sys.stderr)
        return EXIT_USAGE
