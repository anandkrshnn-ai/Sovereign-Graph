# ADR-0001: Hybrid Pipeline Architecture for Stage 5 Ontology Discovery

- **Status:** Accepted (design baseline for Stage 5)
- **Date:** 2026-12-12
- **Applies to:** Stage 5 — Discovery with provenance (`packages/okf`, `packages/local-ai-bridge`, future `packages/discovery`)
- **Evidence basis:** Automatic Ontology Generation research synthesis (12 December 2026), covering classic ontology-learning foundations and 2023–2026 LLM systems (LLMs4OL, Text2KGBench, EDC, OntoGPT/SPIRES, GraphRAG, AutOnto, KGGen, AutoSchemaKG, OntoAxiom, AutoOntic, and 2026 validation-loop pipelines).

---

## 1. Context

Stage 5 introduces automated discovery of candidate ontology concepts, hierarchy edges, and relations from unstructured enterprise documents. Two competing approaches exist in the literature:

1. **End-to-end / one-shot LLM ontology generation** — prompting an LLM to emit a full ontology or OWL schema directly from text.
2. **Hybrid staged induction with symbolic validation and human review** — schema-free extraction, embedding-based clustering and canonicalisation, local hierarchy induction, conservative constraint mining, symbolic CI validation, and steward sign-off at schema-freeze points.

Empirical findings from 2023–2026 establish a steep difficulty gradient across ontology-learning layers:

| Layer | Observed LLM capability | Evidence & caveats |
|---|---|---|
| Term extraction & typing (familiar domains) | Strong | LLMs4OL: GPT-3.5 term-typing MAP@1 91.7% on WordNet (index/secondary summary). Performance drops sharply on specialist domains. |
| Taxonomic (`is-a`) placement | Moderate | LLMs4OL: GPT-4 taxonomy F1 78.1% on UMLS (2023). AutoOntic (Nov 2026 preprint): Inverse Text2KGBench exact type match 53.6–58.6% (TekGen) and 27.3–42.4% (WebNLG); graded match (exact + broader + narrower) 90.8–93.9% (TekGen) and 87.2–88.7% (WebNLG). |
| Open non-taxonomic relation discovery | Weak | Best LLMs4OL non-taxonomic relation discovery under 50% F1; specialist corpora drop much lower. |
| Formal axioms (`domain`, `range`, `disjointWith`, cardinality) | Weakest | OntoAxiom (Dec 2025 preprint, 9 ontologies, 12 LLMs, class/property name lists): mean F1 `subclass` 0.359, `subProperty` 0.106, `disjoint` 0.095, `domain` 0.038, `range` 0.030. |

Two additional findings govern how Sovereign Graph must validate induced schemas:
- **Schema conformance is not correctness:** Text2KGBench baselines achieved high ontology conformance (~0.83–0.93) alongside low F1 (~0.30–0.35).
- **Synonym vs. hyponym confusion is the primary canonicalisation failure mode:** induced schemas routinely over-merge hyponyms (e.g. collapsing `documentary film` into `film`) or fail to merge true synonyms (`movie` ≈ `film`).

---

## 2. Decision

Stage 5 **will not** implement one-shot LLM ontology generation and **will not** auto-publish or auto-assert formal OWL axioms. Instead, Stage 5 will implement a **checkpointed hybrid pipeline** that outputs `status: draft` OKF bundles into git for symbolic CI validation and steward review by exception.

### 2.1 Mandatory pipeline stages

Every stage persists its intermediate artefact so runs are inspectable, resumable, and diffable:

1. **Scope & seed first**
   - Require 15–30 competency questions (CQs) per domain and seed with any existing verified OKF bundle (or standard vocabulary) rather than inducing from a blank slate. Seeded runs outperform unseeded runs on information retention (AutoOntic MINE-1: 88.00% seeded vs. 85.87% unseeded).
2. **Deterministic structure first; local LLM extraction for prose only**
   - Structured sources (databases, tables, keys) belong in Stage 4's deterministic profiler (`sqlalchemy.inspect`), never an LLM.
   - For unstructured documents, extract typed triples through `packages/local-ai-bridge` with PII redaction enforced **before** inference and zero remote egress unless `SOVEREIGN_ALLOW_REMOTE_LLM=true`.
   - Every candidate triple/concept must carry provenance: source document URI, character span, extractor model + version, confidence, and timestamp — stored in OKF `generated.by` and `sources[]` with `status: draft` and **no `verified:` block**.
3. **Embedding clustering + local LLM canonicalisation (EDC / AutoOntic pattern)**
   - Cluster candidate entity types and relation phrases with local embeddings + density clustering (e.g. HDBSCAN) to avoid quadratic pairwise adjudication cost.
   - Adjudicate merges/splits per cluster with an explicit **synonym vs. hyponym test** (`movie ≈ film` -> merge; `documentary film != film` -> keep distinct).
4. **Local acyclic hierarchy induction**
   - Induce `is-a` links incrementally via generality-ordered insertion, local parent/child verification, and retroactive reparenting — enforcing an acyclic DAG/forest rather than prompting for a whole taxonomy in one pass.
5. **Conservative constraint mining (hints only)**
   - Mine `domain` / `range` constraints conservatively via lowest common ancestor with explicit support/confidence tiers (e.g. Hard >= 0.90, Soft >= 0.50, Hint >= 0.20) stored as **non-binding hints** for steward review.
   - **Never** auto-assert `owl:disjointWith`, equivalence, or cardinality axioms without explicit human sign-off.
6. **Symbolic validation loop in CI (capped iterations)**
   - Before a draft bundle reaches a steward PR, validate symbolically:
     - RDF parsing (`rdflib`) and SHACL shapes (`sovereign_okf/shapes.py`).
     - Acyclicity, orphan-class, and unsatisfiability/pitfall checks.
     - Competency-question SPARQL regression queries against the compiled graph.
   - Feed validation errors back to the repair step with a hard iteration cap (e.g. max 3 attempts); fail closed to human review if unresolved.

### 2.2 Governance & human-in-the-loop boundary

- All generated concepts land on a PR branch as `status: draft`, so `OKFGuard` automatically escalates (`okf.unverified`) until a steward adds `verified:`.
- Stewards **review by exception**, not every instance:
  1. Approve top-level classes and the canonical relation vocabulary.
  2. Adjudicate cluster merges/splits above a frequency threshold.
  3. Review and explicitly sign off on every formal axiom (`domain`, `range`, `disjointWith`, cardinality).
  4. Sample-audit extracted instances and provenance spans.
- Git-version the OKF bundle, extraction prompt templates, and model versions together so corpus-update diffs are reproducible via `sovereign_okf.cli impact`.

---

## 3. Consequences

### Positive
- Aligns directly with Sovereign Graph's existing authority model (`git bundle -> validate -> impact -> sync()`), reusing `status: draft`, `generated.by`, `sources[]`, SHACL validation, and `local-ai-bridge` PII redaction without inventing a side-channel schema.
- Eliminates the highest-risk LLM failure modes (silent axiom hallucination, cyclic hierarchies, synonym/hyponym collapse) before anything can reach the triple store or Neo4j projection.
- Keeps the zero-egress guarantee intact (local embeddings + local LLM bridge).

### Trade-offs & limits
- Higher engineering budget for canonicalisation, validation, and review UX than for raw extraction.
- Expect 30–60% exact type match against a gold schema on open prose (most misses being granularity differences) and near-zero reliability for unreviewed formal axioms.
- Small corpora lack sufficient statistical support for clustering and constraint mining; in those cases, schema-given population (OntoGPT/SPIRES style) over a human-authored OKF bundle is preferred over schema induction.

---

## 4. Stage 5 Acceptance Criteria (derived from this ADR)

1. Given a sample corpus of unstructured documents, the pipeline emits a `status: draft` OKF bundle where every candidate concept carries `generated.by` and `sources[]` with document + span provenance.
2. Canonicalisation regression tests prove the synonym-vs-hyponym rule (`movie`/`film` merged; `documentary film`/`film` kept distinct) and guarantee an acyclic hierarchy.
3. No `disjointWith` or cardinality axioms are emitted automatically; domain/range suggestions include support/confidence metadata.
4. `sovereign_okf.cli validate` (SHACL) and competency-question SPARQL checks pass on the compiled output, and `OKFGuard` returns `ESCALATE` (`okf.unverified`) until a steward adds `verified:`.
5. Structural socket-level no-egress test (`socket.socket.connect` / `socket.create_connection` patched to raise) passes in default local mode, and `assert_no_pii_in_mapping` passes on all logs, spans, and audit entries.

---

## 5. Evidence Caveats

Preserved verbatim from the 12 December 2026 research snapshot so operational claims stay honest:
- **AutoOntic** (Nov 2026) and **OntoAxiom** (Dec 2025) are preprints, not yet peer-reviewed; AutoOntic's abstract claim of ">90%" does not hold for WebNLG in its own Table 1 (~87–89%), and OntoAxiom's robust finding is the relative ordering across axiom types rather than individual model scores.
- **AutoSchemaKG** (May 2025 preprint) reports 92% vs. 95% schema alignment across versions (author-reported, LLM-judged).
- **AutOnto** (KGSWC 2024 / LNCS 2025) exact metrics were paywalled and not independently verified from full text.
- **LLMs4OL** 2024/2025 best-score figures cited in the synthesis come from secondary summaries and should be verified against primary challenge papers before quoting externally.
