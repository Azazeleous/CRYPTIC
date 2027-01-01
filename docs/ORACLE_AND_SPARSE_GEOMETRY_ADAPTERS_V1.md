# Oracle + Sparse Geometry Adapters v1

This branch adds two additive adapters to the existing CRYPTIC source of truth.

## KW Oracle
`src/oracle/kw_phase.py` exposes deterministic prime-square-root phase coordinates. The unwrapped phase is authoritative; wrapped phase is for torus/display projection. Time is an explicit caller-supplied experiment coordinate so tests can replay exactly.

The square-root prime frequencies provide the established rational-independence/Kronecker-Weyl baseline for finite-dimensional torus flows. Finite runs do not prove equidistribution. The driver is not entropy, a clock source, a nonce generator, or a security primitive.

## Sparse Christoffel view
`src/geometry/sparse.py` derives a sparse view from the existing dense finite-difference Christoffel tensor. It uses Levi-Civita lower-index symmetry and a declared numeric tolerance. Values omitted by tolerance are not asserted to be mathematically exact zeros. The report includes the dense source, retained entries, omitted values, reconstructed tensor, and maximum reconstruction error.

## Tests
```bash
python -m unittest tests.test_kw_phase_oracle tests.test_sparse_christoffel -v
```

These tests are additive. They do not replace the existing Riemannian field suite. Run the full project CI before merging.
