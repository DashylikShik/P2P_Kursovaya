"""Stage 6.4 repeatable process-level experiments and transparent raw-data aggregation.

Does not alter existing node/DHT/tunnel sources. Every run creates a fresh network.
Never hides unsuccessful trials or substitutes a successful one for a failed run.
"""
from __future__ import annotations

import csv
import json
import statistics
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCENARIOS = ('cold', 'keeper', 'relay', 'seed')
SCHEMES = ('star', 'ring')
RUN_COLUMNS = ('scheme', 'scenario', 'repetition', 'random_seed', 'success',
               'report_path', 'code_revision', 'error', 'elapsed_ms',
               'convergence_rounds', 'convergence_elapsed_ms', 'fraction_nonfull', 'lookups_collected',
               'lookups_successful_multihop', 'mean_lookup_ms', 'mean_rpc',
               'store_acks', 'remote_value_found', 'unknown_node_found',
               'relay_recovery_ms', 'e2e_ack_after_recovery', 'closed_after_recovery')
LOOKUP_COLUMNS = ('scheme', 'repetition', 'random_seed', 'origin', 'destination',
                  'found', 'unknown_before', 'intermediate_queried',
                  'rpc_count', 'iterations', 'elapsed_ms')
AGGREGATE_COLUMNS = ('scheme', 'scenario', 'attempted', 'passed', 'failed',
                     'success_fraction', 'measure', 'observations', 'min',
                     'max', 'median', 'mean', 'p95')


def plan(schemes: list[str], scenarios: list[str], runs: int, base_seed: int) -> list[dict]:
    if type(runs) is not int or not 1 <= runs <= 100:
        raise ValueError('runs must be between 1 and 100')
    if type(base_seed) is not int:
        raise ValueError('base_seed must be an integer')
    if not schemes or not scenarios or any(s not in SCHEMES for s in schemes) or any(c not in SCENARIOS for c in scenarios):
        raise ValueError('unknown or empty scheme/scenario selection')
    if len(set(schemes)) != len(schemes) or len(set(scenarios)) != len(scenarios):
        raise ValueError('scheme/scenario names must not repeat')
    return [dict(scheme=s, scenario=c, repetition=i+1, random_seed=base_seed+i)
            for i in range(runs) for c in scenarios for s in schemes]


def _get_acks(replication: dict) -> int | None:
    placement = replication.get('placement', {})
    acknowledgements = placement.get('acknowledgements')
    if not isinstance(acknowledgements, list):
        return None
    return sum(bool(a.get('ack')) for a in acknowledgements)


def row_from_report(meta: dict, report: dict | None, folder: Path | None,
                    error: str = '') -> dict:
    row = {column: None for column in RUN_COLUMNS}
    row.update({name: meta[name] for name in ('scheme', 'scenario', 'repetition', 'random_seed')})
    row['error'] = error
    row['success'] = bool(report.get('success')) if isinstance(report, dict) else False
    if not isinstance(report, dict):
        return row
    phases = report.get('phases', {})
    row['report_path'] = str(folder / 'report.json') if folder else None
    row['code_revision'] = report.get('code_revision')
    row['error'] = ' | '.join(str(x) for x in report.get('errors', [])) or error
    row['elapsed_ms'] = report.get('elapsed_ms')
    if meta['scenario'] == 'cold':
        rounds = phases.get('convergence', [])
        if report.get('checks', {}).get('converged'):
            row['convergence_rounds'] = len(rounds)
        row['convergence_elapsed_ms'] = report.get('convergence_elapsed_ms')
        row['fraction_nonfull'] = report.get('fraction_nonfull')
        row['lookups_collected'] = report.get('lookups_collected')
        row['lookups_successful_multihop'] = report.get('lookups_successful_multihop')
        row['mean_lookup_ms'] = report.get('mean_lookup_ms')
        row['mean_rpc'] = report.get('mean_rpc')
    elif meta['scenario'] in ('keeper', 'seed'):
        row['store_acks'] = _get_acks(phases.get('replication', {}))
        row['remote_value_found'] = phases.get('after_failure_value', {}).get('found')
        if meta['scenario'] == 'seed':
            row['unknown_node_found'] = phases.get('after_failure_node', {}).get('result', {}).get('found')
    elif meta['scenario'] == 'relay':
        row['relay_recovery_ms'] = phases.get('recovery', {}).get('elapsed_ms')
        row['e2e_ack_after_recovery'] = report.get('checks', {}).get('e2e_ack_after_recovery')
        row['closed_after_recovery'] = report.get('checks', {}).get('closed_after_recovery')
    return row


def lookup_rows(meta: dict, report: dict) -> list[dict]:
    if meta['scenario'] != 'cold':
        return []
    output = []
    for lookup in report.get('phases', {}).get('lookups', []):
        row = {k:meta[k] for k in ('scheme', 'repetition', 'random_seed')}
        row.update({k:lookup.get(k) for k in LOOKUP_COLUMNS if k not in row})
        output.append(row)
    return output


def _numbers(rows: list[dict], field: str) -> list[float]:
    return [float(r[field]) for r in rows
            if type(r.get(field)) in (int,float)]  # bool deliberately excluded


def _p95_nearest_rank(values: list[float]) -> float | None:
    """P95 only when sample size >= 20 (nearest-rank definition)."""
    if len(values) < 20:
        return None
    import math
    ordered=sorted(values)
    return ordered[math.ceil(0.95 * len(ordered)) - 1]


def aggregate(rows: list[dict], lookups: list[dict]) -> list[dict]:
    aggregated = []
    for scheme in SCHEMES:
        for scenario in SCENARIOS:
            selected = [r for r in rows if r['scheme'] == scheme and r['scenario'] == scenario]
            if not selected:
                continue
            passed = sum(r['success'] is True for r in selected)
            # Always count failed/incomplete experiments in denominator.
            samples = [('experiment_elapsed_ms', _numbers(selected, 'elapsed_ms'))]
            if scenario == 'cold':
                ls = [l for l in lookups if l['scheme'] == scheme]
                samples += [('convergence_rounds', _numbers(selected, 'convergence_rounds')),
                            ('cold_convergence_ms', _numbers(selected, 'convergence_elapsed_ms')),
                            ('lookup_elapsed_ms', _numbers(ls, 'elapsed_ms')),
                            ('lookup_rpc_count', _numbers(ls, 'rpc_count'))]
            elif scenario == 'relay':
                samples.append(('relay_recovery_and_delivery_ms', _numbers(selected, 'relay_recovery_ms')))
            for measure, numbers in samples:
                r = dict(scheme=scheme, scenario=scenario, attempted=len(selected),
                         passed=passed, failed=len(selected)-passed,
                         success_fraction=round(passed / len(selected), 4),
                         measure=measure, observations=len(numbers),
                         min=None, max=None, median=None, mean=None, p95=None)
                if numbers:
                    r.update(min=round(min(numbers),3), max=round(max(numbers),3),
                             median=round(statistics.median(numbers),3),
                             mean=round(statistics.mean(numbers),3))
                    p95=_p95_nearest_rank(numbers)
                    r['p95']=round(p95,3) if p95 is not None else None
                aggregated.append(r)
    return aggregated


def _save_csv(path: Path, fields: tuple[str, ...], rows: list[dict]) -> None:
    with path.open('w', encoding='utf-8-sig', newline='') as f:
        writer=csv.DictWriter(f, fieldnames=fields, extrasaction='ignore')
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def save_series(output: Path, plan_rows: list[dict], rows: list[dict],
                lookups: list[dict], *, finished: bool=False) -> None:
    output.mkdir(parents=True, exist_ok=True)
    _save_csv(output/'runs.csv', RUN_COLUMNS, rows)
    _save_csv(output/'lookups.csv', LOOKUP_COLUMNS, lookups)
    agg=aggregate(rows, lookups)
    _save_csv(output/'aggregate.csv', AGGREGATE_COLUMNS, agg)
    (output/'summary.json').write_text(json.dumps({
        'updated_utc':datetime.now(timezone.utc).isoformat(),
        'finished':finished, 'planned':len(plan_rows), 'attempted':len(rows),
        'successful':sum(r['success'] for r in rows),
        'note':'Every unsuccessful run remains in denominator; missing metric samples are excluded only from numerical summaries.',
        'p95_definition':'nearest-rank; only with at least 20 measurements',
        'convergence_time_warning':'cold_convergence_ms includes startup, bootstrap, and convergence rounds; experiment_elapsed_ms includes the full run and cleanup',
        'active_tunnel_message_warning':'Relay demos send one before and one after failure; these rows DO NOT represent 30 established-session latency measurements.',
        'aggregates':agg}, ensure_ascii=False,indent=2),encoding='utf-8')


def run_one(meta: dict, n: int, timeout: float, output: Path, lookups: int=30) -> tuple[dict,Path]:
    # Lazy imports: analysis/tests need not launch TLS processes.
    if meta['scenario'] == 'cold':
        from stage6_process_lab import run
        return run(n,meta['scheme'],lookups,timeout,output,random_seed=meta['random_seed'])
    if meta['scenario'] in ('keeper', 'seed'):
        from stage6_failure_lab import run
        return run(n,meta['scheme'],meta['scenario'],timeout,output,random_seed=meta['random_seed'])
    from stage6_relay_process_lab import run
    return run(n,meta['scheme'],timeout,output,random_seed=meta['random_seed'])
