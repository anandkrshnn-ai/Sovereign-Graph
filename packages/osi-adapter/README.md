# sovereign_osi_adapter

Minimal semantic-model layer in the spirit of open semantic interchange (Apache Ossie / OSI): datasets, fields,
metrics (with certification), relationships. **A small subset, not a conformant implementation** — extra properties go in `extra`.

```python
from sovereign_osi_adapter import load_model, fingerprint, validate_joins, require_valid_joins, join_path, check_answerable
m = load_model({...})           # or load_model_file("model.json" | "model.yaml" with PyYAML)
fingerprint(m)                  # canonical sha256: stable across key/list order → GitOps-friendly
validate_joins(m)               # report: [] when every relationship resolves with compatible types
require_valid_joins(m)          # gate: raises JoinValidationError(problems) — use in CI / GitOps
join_path(m, "orders", "regions")                        # shortest valid path, e.g. [o_c, c_r]
check_answerable(m, ["revenue"], ["regions.zone"])       # {answerable, reasons, metrics_used, join_paths}
```
* Dimensions may be any number of joins away (BFS, cycle-safe, relationships usable in both directions); paths are
  deterministic regardless of declaration order.
* Join validation is **scoped to the path used**: a broken relationship elsewhere does not veto an unrelated question.
  If a dimension is only reachable through a broken join, the reason names it. `strict_joins=True` applies the
  model-wide gate instead.
* `require_certified=True` (default) makes certification a **gate**, not just a label.
* Also available over HTTP: `POST /semantic/check-answerable`.
