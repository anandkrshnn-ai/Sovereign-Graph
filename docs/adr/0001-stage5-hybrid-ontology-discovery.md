# Discovery design — what the evidence supports, and what it forbids

Status: design note for Stage 4 (connector + profiling) and Stage 5 (discovery).
Input: `Automatic_Ontology_Generation.html` (research snapshot, 12 December 2026) —
a survey of ontology-learning systems 1992–2026 with per-claim evidence tags.

This note exists so the discovery stage is built against measured behaviour rather than
ambition. Every number below is attributed; where the source itself flags a number as
unverified, it is flagged here too.

---

## 1. The short version

The survey's verdict is that the practical state of the art is a **hybrid**: schema-free
LLM extraction → embedding clustering and canonicalisation → local-LLM adjudication →
symbolic validation → human review at schema-freeze points. Systems claiming fully
autonomous construction produce useful *typed graphs and draft schemas*, not verified
ontologies with rich axioms.

Three consequences for Sovereign Graph:

1. **Our architecture is the recommended one.** OKF's `unverified → machine-confirmed →
   human-reviewed` tiers, with enforcement at read time, *is* the "drafts requiring
   validation" posture the evidence supports. Nothing here argues for changing it.
2. **We have already built the half that most projects skip.** SHACL shapes, rdflib
   parsing, deterministic Turtle compilation, SPARQL assertions in CI. The survey's
   recommended validation stack (step 6) is largely present. The gap is extraction, not
   governance.
3. **Formal axioms are out of scope.** Do not build an OWL reasoner and do not promise
   reasoning. See §3.

---

## 2. The difficulty gradient, with the numbers

The evidence shows a steep drop from task to task. Plan the product around the top three
rows, not the bottom two.

| Layer | Evidence | Reading |
|---|---|---|
| Term typing | LLMs4OL, GPT-3.5, WordNet: **MAP@1 91.7%** | Strong in familiar domains |
| Taxonomy placement | LLMs4OL, GPT-4, UMLS: **F1 78.1%** | Moderate |
| Non-taxonomic relations | LLMs4OL: **best result under 50% F1** | Weak — the stated key challenge |
| Axioms (subclass) | OntoAxiom, Dec 2025: **F1 0.359** | Weak |
| Axioms (domain / range) | OntoAxiom: **F1 0.038 / 0.030** | Effectively unusable |

Two caveats that matter more than the numbers:

- OntoAxiom's input was *class and property name lists*, not a full corpus — the survey
  says so itself ("task design matters"). The robust finding is the **ordering across
  axiom types**, not the absolute values. Do not quote 0.030 as "our expected score".
- Familiar-vocabulary tasks sit near ceiling (WordNet term typing F1 0.9938 in one 2024
  system) while specialist and non-taxonomic tasks sit near the floor (FoodOn 0.0084 in
  2025). Performance tracks **how public the domain is** — which is the opposite of the
  private, specialist domains where customers actually want this.

**And the finding that should shape the UI:** on AutoOntic's inverse Text2KGBench run,
exact type match was 53.6–58.6% (TekGen) and 27.3–42.4% (WebNLG), but *graded* match —
exact plus broader plus narrower — was 90.8–93.9% and 87.2–88.7%. Most misses are
**granularity**, not wrongness. The system usually knows the right neighbourhood and
picks the wrong level.

That single fact changes what the review UI must do: a steward is not correcting
nonsense, they are moving concepts up or down a level. Build for that.

---

## 3. Decision: no OWL reasoning, domain/range as soft hints

Adopt the survey's step 5 verbatim:

> Mine constraints conservatively. Domain/range as **soft hints** with support/confidence;
> do not assert disjointness or cardinality without human sign-off.

Concretely, for us:

- `sg:domainOf` / `sg:rangeOf` are **annotations with a confidence and a support count**,
  never SHACL constraints. They inform ranking and review, they do not reject data.
- No `owl:disjointWith`, no cardinality restrictions, no `owl:equivalentClass` generated
  by a model. If a human writes them, we validate them; we never infer them.
- Confidence bands, borrowed from AutoOntic's scheme because they are easy to explain to
  a steward: **Hard ≥ 0.90, Soft ≥ 0.50, Hint ≥ 0.20**, computed as support share across
  observed instances.

This also means the SHACL shapes we already ship stay about *our* vocabulary (status,
trust tier, fingerprint, actor format), not about customer domain semantics. That is the
right split: we can guarantee our own metadata; we cannot guarantee their domain.

---

## 4. The pipeline, mapped to this repository

| # | Stage (survey) | Where it goes | Exists today? |
|---|---|---|---|
| 1 | Scope: 15–30 competency questions before inducing anything | `bundles/<domain>/competency-questions.md` + a SPARQL suite | ❌ |
| 2 | Representation by need: SKOS for thesaurus, RDFS for hierarchy + domain/range, LinkML as authoring schema | OKF concept types; we already compile to Turtle | 🟡 partial |
| 3 | Schema-free extraction → embedding clustering → LLM adjudication | `packages/discovery` (new), local models via `sovereign_local_ai_bridge` | ❌ |
| 4 | Local hierarchy induction: ordered insertion, parent/child checks, reparenting — **not** one-shot prompting | `packages/discovery/hierarchy.py` | ❌ |
| 5 | Conservative constraint mining (soft hints) | `packages/discovery/constraints.py` | ❌ |
| 6 | Symbolic validation in CI: rdflib parse, SHACL, competency-question → SPARQL regression | **mostly built** — `shapes.py`, `compile.py`, `store.query()`, `store-integration` job | ✅ |
| 7 | Humans at high-leverage points: approve top-level classes and the relation vocabulary; adjudicate merges above a frequency threshold; review all axioms; sample-audit instances | `OKFGuard` escalation + the review queue | ✅ mechanism, ❌ queue UI |
| 8 | Version and provenance: git-versioned ontology, prompts, model versions; source spans; diff on corpus change | OKF `sources[]`, `generated.by`, `impact` | ✅ |

The shape of the work is therefore: **build 1, 3, 4, 5, 7-UI. Do not rebuild 6 and 8.**

### Where extraction lands

Every extracted candidate is an OKF concept written as a draft:

```yaml
type: Concept
title: Documentary film
status: draft
generated: { by: local-llm/llama3.2-8b@q4, at: 2026-12-12T09:14:00Z }
sources:
  - id: corpus-12
    resource: s3://corpus/film-history.pdf#p41
    author: process:extractor/0.1
confidence: 0.63          # extractor confidence, distinct from trust tier
```

`status: draft` with no `verified` field means `OKFGuard` escalates it — the governance
layer does the work with no new code. That is the whole reason to write into OKF rather
than a side table.

---

## 5. The one rule to get right: synonym versus hyponym

The survey calls this the canonicalisation test, and it is where induced schemas most
often go wrong:

- `movie ≈ film` → **merge** (synonym)
- `documentary film ≠ film` → **keep** (hyponym: it is a *kind of* film)

An embedding threshold alone gets this wrong in both directions — the strings are equally
close. The pipeline needs an explicit **hyponym test** at adjudication time: ask the model
"is A a kind of B, or another name for B?" and require a two-way answer, then record the
decision with its evidence so a steward can see *why* two concepts were merged.

Acceptance test for this, before any corpus work:

```python
def test_synonym_merges_but_hyponym_does_not():
    assert adjudicate("movie", "film") == "merge"
    assert adjudicate("documentary film", "film") == "keep"
    assert adjudicate("picture", "film") == "keep"      # polysemous: picture ≠ film in most senses
```

That test is cheap and it pins the behaviour the survey says is most fragile.

---

## 6. Evaluation: competency questions as SPARQL regression

The survey's evaluation section is blunt: there is no single gold ontology, exact-match F1
punishes legitimate granularity differences, and LLM-as-judge is circular when the judge
shares a family with the generator.

The metric family we can actually own is the **structural** one, and we already have the
machinery:

1. A domain bundle ships `competency-questions.md` with 15–30 questions, each written as a
   SPARQL query with an expected result.
2. CI runs them against the published graph (`store.query()`, already implemented).
3. The pass rate is the score. It is deterministic, cheap, and it measures what the
   customer cares about rather than similarity to a schema we invented.

Add the cheap structural checks at the same time: no cycles in the hierarchy, no orphan
concepts, no unsatisfiable classes, annotation coverage. All are queries over the same
graph.

**Do not** build an LLM-as-judge evaluation. It would be the easiest thing to add and the
least trustworthy number in the repo.

---

## 7. Cost and latency, stated honestly

- AutoOntic used ~8.5M tokens to evaluate one benchmark corpus.
- AutoSchemaKG reportedly consumed ~78,400 GPU-hours for its 50M-document run.
- Pairwise adjudication is quadratic without clustering or blocking — hence the
  embedding-cluster-then-adjudicate design rather than all-pairs prompting.

For a sovereign, on-premise deployment this means: cluster aggressively, adjudicate per
cluster (not per pair), cache aggressively, and cap tokens per document. Publish the
per-document token cost in the README once measured, the way we publish PII precision.

---

## 8. Acceptance criteria for Stage 4/5

A stage is not done until each of these is a command:

1. `make profile SOURCE=postgres://…` writes a draft OKF bundle; `make validate` conforms;
   `OKFGuard` returns ESCALATE for every profiled concept.
2. A steward adds `verified:` to one concept; the same call returns ALLOW. (This proves the
   trust tier is doing the work.)
3. `make cq` runs the competency-question suite against the published graph and reports a
   pass rate; a deliberately broken bundle fails it.
4. The hyponym test in §5 passes.
5. Extraction writes source spans for every candidate; a candidate with no span is rejected
   by a test.
6. Domain/range appear only as annotations with confidence and support; a test asserts no
   generated `owl:disjointWith` or cardinality restriction exists in any compiled artefact.
7. The per-document token cost is measured and printed by `make bench`.

---

## 9. What we will not build, and why

| Not building | Because |
|---|---|
| OWL reasoner over generated axioms | domain/range F1 0.038/0.030 (OntoAxiom); axioms are the weakest layer in every system surveyed |
| One-shot "generate the ontology" prompting | the evidence is for ordered insertion with parent/child checks and reparenting; one-shot is where granularity errors come from |
| Disjointness or cardinality inference | the survey explicitly says human sign-off; the cost of a wrong disjointness axiom is a rejected valid fact |
| LLM-as-judge evaluation | circular when judge and generator share a family; competency questions are deterministic and cheaper |
| Claims of "automatic ontology" | the honest product claim is *draft schema + governed review*; the survey's own verdict line says exactly that |

---

## 10. What to put in the README

Replace any claim of automatic ontology generation with the sentence the evidence supports:

> Sovereign Graph turns a corpus or a database into a **draft** ontology — typed concepts,
> a hierarchy, a relation vocabulary with confidence, and provenance for every assertion —
> then refuses to serve any of it until a steward has verified it. Expect the draft to be
> roughly right at the level of a concept and sometimes wrong about its level of detail;
> expect it never to be silently trusted.

That sentence is defensible in front of a DPO, and it is what the research actually says.
