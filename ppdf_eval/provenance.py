"""Reproducible source/environment descriptions and signed evidence manifests."""
from __future__ import annotations
import hashlib
from importlib.metadata import PackageNotFoundError, version
import json
from pathlib import Path
import platform
import subprocess
import sys


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=False).encode('utf-8')


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def environment():
    root = Path(__file__).resolve().parents[1]
    def git(*args):
        try:
            return subprocess.check_output(['git', *args], cwd=root,
                stderr=subprocess.DEVNULL, text=True).strip()
        except (OSError, subprocess.CalledProcessError):
            return None
    packages = {}
    for name in ('cryptography', 'psutil', 'phe', 'pytest', 'matplotlib'):
        try:
            packages[name] = version(name)
        except PackageNotFoundError:
            packages[name] = None
    from . import __version__
    return {
        'implementation_version': __version__,
        'python_version': sys.version, 'python_executable': sys.executable,
        'platform': platform.platform(), 'machine': platform.machine(),
        'processor': platform.processor(), 'package_versions': packages,
        'git_revision': git('rev-parse', 'HEAD'),
        'git_worktree_status': git('status', '--porcelain'),
        'source_sha256': {str(p.relative_to(root)).replace('\\', '/'): sha256_file(p)
                          for p in sorted((root / 'ppdf_eval').glob('*.py'))},
    }


def acquisition_manifest(records):
    from .dataset import dataset_digest
    return {
        'dataset_sha256': dataset_digest(records), 'record_count': len(records),
        'records': [{'record_id': r.record_id,
                     'sha256': hashlib.sha256(r.canonical_bytes()).hexdigest()}
                    for r in records],
    }
