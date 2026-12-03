"""Deterministically generated, entirely synthetic fraud-investigation records."""
from __future__ import annotations
from dataclasses import dataclass, asdict
from hashlib import sha256
import json
import random
import re
from typing import Iterable

TOKEN_RE = re.compile(r"[a-z0-9]+", re.IGNORECASE)
DEFAULT_OR = ('invoice', 'transfer', 'refund')
DEFAULT_AND = ('invoice', 'transfer')

@dataclass(frozen=True)
class Record:
    record_id: str
    text: str
    amount_cents: int
    label_relevant: bool
    sensitive: bool
    category: str

    def __post_init__(self):
        if not isinstance(self.record_id, str) or not self.record_id.strip():
            raise ValueError('record_id must be a nonempty string')
        if not isinstance(self.text, str):
            raise ValueError('text must be a string')
        if type(self.amount_cents) is not int or self.amount_cents < 0:
            raise ValueError('amount_cents must be a nonnegative integer')
        if type(self.label_relevant) is not bool or type(self.sensitive) is not bool:
            raise ValueError('relevance and sensitivity labels must be booleans')
        if not isinstance(self.category, str) or not self.category.strip():
            raise ValueError('category must be a nonempty string')

    def canonical_bytes(self) -> bytes:
        return json.dumps(asdict(self), ensure_ascii=False, sort_keys=True,
                          separators=(',', ':')).encode('utf-8')


def tokenize(text: str) -> set[str]:
    return set(TOKEN_RE.findall(text.lower()))


def dataset_digest(records: Iterable[Record]) -> str:
    digest = sha256()
    for record in records:
        payload = record.canonical_bytes()
        digest.update(len(payload).to_bytes(8, 'big'))
        digest.update(payload)
    return digest.hexdigest()


# Category proportions intentionally make keyword retrieval imperfect.
# 'relevant_broad' includes genuinely relevant documents missed by the AND query.
# 'irrelevant_ambiguous' contains keyword false positives.
DISTRIBUTION = (
    ('relevant_exact', 16), ('relevant_broad', 6),
    ('irrelevant_ambiguous', 13), ('irrelevant_related', 18),
    ('irrelevant_private', 25), ('irrelevant_public', 22),
)
TEMPLATES = {
    'relevant_exact': 'invoice transfer diversion suspicious beneficiary ledger id{num}',
    'relevant_broad': 'payment redirection unauthorized bank beneficiary id{num}',
    'irrelevant_ambiguous': 'invoice transfer for legitimate family expense id{num}',
    'irrelevant_related': 'refund invoice for routine subscription id{num}',
    'irrelevant_private': 'confidential health appointment family diary id{num}',
    'irrelevant_public': 'community notice public library schedule id{num}',
}


@dataclass(frozen=True)
class SyntheticProfile:
    """Controlled variations; relevance labels are drawn before keyword presence."""
    relevance_rate: float = .2
    sensitivity_rate: float = .3
    relevant_keyword_rate: float = .85
    irrelevant_keyword_rate: float = .15
    keyword_count: int = 2
    payload_words: int = 0

    def __post_init__(self):
        for name in ('relevance_rate', 'sensitivity_rate', 'relevant_keyword_rate',
                     'irrelevant_keyword_rate'):
            value = getattr(self, name)
            if type(value) not in (int, float) or not 0 <= value <= 1:
                raise ValueError(f'{name} must be between 0 and 1')
        if type(self.keyword_count) is not int or not 1 <= self.keyword_count <= 32:
            raise ValueError('keyword_count must be between 1 and 32')
        if type(self.payload_words) is not int or not 0 <= self.payload_words <= 10000:
            raise ValueError('payload_words must be between 0 and 10000')

    @property
    def keywords(self):
        return (('invoice', 'transfer') + tuple(f'term{i}' for i in range(2, 32)))[:self.keyword_count]


def generate_records(n: int, seed: int = 2026, *,
                     profile: SyntheticProfile | None = None) -> list[Record]:
    if n < 1:
        raise ValueError('number of records must be positive')
    rng = random.Random(seed)
    if profile is not None:
        result = []
        for i in range(n):
            relevant = rng.random() < profile.relevance_rate
            sensitive = rng.random() < profile.sensitivity_rate
            probability = (profile.relevant_keyword_rate if relevant
                           else profile.irrelevant_keyword_rate)
            words = [w for w in profile.keywords if rng.random() < probability]
            words += ['record', f'id{i:08d}'] + ['payload'] * profile.payload_words
            result.append(Record(f'R{i:07d}', ' '.join(words), rng.randint(100, 700_000),
                                 relevant, sensitive, 'controlled_synthetic'))
        return result
    choices = [x for x, weight in DISTRIBUTION for _ in range(weight)]
    records: list[Record] = []
    for i in range(n):
        category = rng.choice(choices)
        relevant = category.startswith('relevant_')
        sensitive = category not in ('irrelevant_public',)
        if category == 'relevant_broad':
            sensitive = rng.random() < .9
        amount = rng.randint(100, 700_000)
        text = TEMPLATES[category].format(num=f'{i:08d}')
        records.append(Record(f'R{i:07d}', text, amount, relevant, sensitive, category))
    return records


def export_jsonl(records: Iterable[Record], path: str) -> None:
    # Existing evidence exports are never overwritten.
    with open(path, 'x', encoding='utf-8') as out:
        for record in records:
            out.write(record.canonical_bytes().decode('utf-8') + '\n')


def import_jsonl(path: str) -> list[Record]:
    result = []
    with open(path, encoding='utf-8-sig') as inp:
        for number, line in enumerate(inp, 1):
            if line.strip():
                try:
                    result.append(Record(**json.loads(line)))
                except (TypeError, ValueError) as exc:
                    raise ValueError(f'invalid record on line {number}: {exc}') from exc
    ids = [x.record_id for x in result]
    if len(ids) != len(set(ids)):
        raise ValueError('duplicate record IDs')
    if not result:
        raise ValueError('input dataset must contain at least one record')
    return result
