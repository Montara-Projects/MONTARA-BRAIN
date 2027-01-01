"""Public V9 isolated fixture: illustrate WHY blanket opening of legacy guards is unsafe.
Deliberately invoke base class methods as a hypothetical convergence design.
Not a claim about a reachable production endpoint."""
import tempfile
from pathlib import Path
from montara_core.adapters.sqlite_jobs import SQLiteJobStore
from test_modular_product_authority import setup,payload
from montara_core.domain.jobs import JobState
with tempfile.TemporaryDirectory() as td:
    store,now,account=setup(Path(td))
    a,p,ids=account("pro")
    b,q,other=account("free")
    product=store.submit_product(a,p,"product","push",payload(ids,1080))
    native=SQLiteJobStore.create(store,b,q,"native")
    # Product worker may only claim its own request.
    winner=store.claim_product()
    assert winner.attempt.job_id==product.id
    assert SQLiteJobStore._claim(store,synthetic_only=True) is None
    store.fail_product(winner)
    # Once native is the only one queued, product claim returns None.
    assert store.claim_product() is None
    attempt=SQLiteJobStore._claim(store,synthetic_only=True)
    assert attempt.job_id==native.id
    # Hypothetical integration bug: exact native ref passes generic finish.
    store.interrupt_product(attempt)
    assert store.get(b,native.id).state==JobState.FAILED
    print("DEMONSTRATED: unscoped product interrupt can terminate a native synthetic job if admitted in shared store")
    assert store.retry_product(a,product.id,winner.attempt.generation).state==JobState.QUEUED
    # A naive legacy claim without type filtering can take the product.
    now[0]+=120
    ref=SQLiteJobStore._claim(store)
    assert ref.job_id==product.id
    print("DEMONSTRATED: unscoped legacy base claim can take a product job if guards are simply removed")
    print("PASS product-only claim and global running gate in mixed fixture")
