# sovereign_osi_adapter

Minimal semantic-model layer in the spirit of open semantic interchange (Apache Ossie / OSI): datasets, fields,
metrics (with certification), relationships. **A small subset, not a conformant implementation** — extra properties go in `extra`.

```python
from sovereign_osi_adapter import load_model, fingerprint, validate_joins, check_answerable
m = load_model({...})           # or load_model_file("model.json" | "model.yaml" with PyYAML)
fingerprint(m)                  # canonical sha256: stable across key/list order → GitOps-friendly
validate_joins(m)               # [] when every relationship resolves with compatible types
check_answerable(m, ["revenue"], ["customers.region"])   # {answerable, reasons, metrics_used}; abstains with reasons
```
`require_certified=True` (default) makes certification a **gate**, not just a label.
