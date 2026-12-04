"""Independent CVE holdout isolation, without relying on declared names alone."""
from __future__ import annotations

from typing import Iterable

from .hashing import sha256_file as sha256


def is_independent_holdout(samples: Iterable) -> bool:
    """All holdouts need lineage, distinct bytes, and disjoint prior evidence.

    Previous exposure in a dev/regression split invalidates *blind* status just
    as previous training does. This does not establish source or label truth.
    """
    samples = list(samples)
    holdouts = [sample for sample in samples if sample.split == 'holdout']
    if not holdouts or any(
            not sample.provenance.get('lineage') for sample in holdouts):
        return False
    prior = [sample for sample in samples if sample.split != 'holdout']
    prior_lineages = {
        str(sample.provenance['lineage'])
        for sample in prior
        if sample.provenance.get('lineage')
    }
    holdout_lineages = {
        str(sample.provenance['lineage']) for sample in holdouts
    }
    if prior_lineages & holdout_lineages:
        return False
    # File-content comparison is mandatory; lineage strings alone are claims.
    previous_sha = {sha256(sample.path) for sample in prior}
    heldout_sha = [sha256(sample.path) for sample in holdouts]
    return (len(heldout_sha) == len(set(heldout_sha)) and
            not previous_sha.intersection(heldout_sha))
