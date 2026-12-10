#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Compliance adapter (#2) — the domain code behind PrismPath's ports for NIST 800-171 assessment.

NO compliance vocabulary lives in the core engine; it lives HERE, behind the ports (ADAPTER_CONTRACT.md).
Built on the **Connector SDK** (`prismpath.workers.connector.BaseConnector` — the six hexagonal ports;
`ComplianceConnector` below), with the module-level functions kept as the stable API exactly like
the SOC adapter's migration. The Attestation port REUSES the core `ledger_airgap` (#53) through
the SDK — proving it is shared core, not re-implemented.
"""
import os, json, hashlib, requests
from prismpath.ledgers import ledger_airgap
from prismpath.workers import deferral# CORE attestation + deferral ports (adapter→core OK; core→adapter is the leak)
from prismpath.workers.connector import BaseConnector  # the Connector SDK — six-port base
from prismpath import canon as _canon_mod   # canon/2 content hashes

# Adjudicator LLM endpoint (OpenAI-compatible /v1/chat/completions). Env-overridable so the same
# adapter runs against the GPU vLLM factory (default) OR an air-gapped CPU llama.cpp llama-server.
GEMMA = os.environ.get("PRISMPATH_LLM_ENDPOINT", "http://127.0.0.1:8888/v1/chat/completions")
MODEL = os.environ.get("PRISMPATH_LLM_MODEL", "gemma4")
HERE = os.path.dirname(os.path.abspath(__file__))
# ---------- Retrieval port: runtime-selectable control catalog (the engine is catalog-agnostic) ----------
STANDARDS = {
    "nist_800171_r2": os.path.join(HERE, "catalog", "nist_800171_r2.json"),   # CMMC's current basis (Rev 2)
    "nist_800171_r3": os.path.join(HERE, "catalog", "nist_800171_r3.json"),   # NIST's current official (Rev 3)
    "nist_800171_ac": os.path.join(HERE, "catalog", "nist_800171_ac.json"),   # legacy AC-only subset
    "ai_safety_testing": os.path.join(HERE, "catalog", "ai_safety_testing.json"),  # AI safety testing (evidence/process)
    "soc2_tsc": os.path.join(HERE, "catalog", "soc2_tsc.json"),                # SOC 2 Trust Services Criteria (Common Criteria)
    "ai_governance": os.path.join(HERE, "catalog", "ai_governance.json"),      # AI governance (NIST AI RMF-structured)
    "nist_800172": os.path.join(HERE, "catalog", "nist_800172.json"),          # NIST SP 800-172 enhanced reqs (CMMC L3 basis)
    "texas_ai": os.path.join(HERE, "catalog", "texas_ai.json"),                # Texas AI governance (TRAIGA HB 149 + SB 1964), applicability-tagged
    "nist_ssdf": os.path.join(HERE, "catalog", "nist_ssdf.json"),              # NIST SP 800-218 SSDF v1.1 (practices as controls, tasks as objectives)
    "eu_cra_annex_i": os.path.join(HERE, "catalog", "eu_cra_annex_i.json"),    # Cyber Resilience Act (EU) 2024/2847 Annex I, verbatim
}
_ACTIVE = os.environ.get("PRISMPATH_STANDARD", "nist_800171_r2")
_CAT_CACHE = {}

def use_standard(std):
    """Select which control catalog the assessment runs against (before running the audit)."""
    global _ACTIVE
    if std not in STANDARDS:
        raise KeyError(f"unknown standard {std}; choose from {sorted(STANDARDS)}")
    _ACTIVE = std
    return _ACTIVE

def active_standard():
    return _ACTIVE

def list_standards():
    out = {}
    for standard, catalog_path in STANDARDS.items():
        try:
            with open(catalog_path, encoding="utf-8") as catalog_file:
                meta = json.load(catalog_file).get("_meta", {})
            out[standard] = {"revision": meta.get("revision"), "controls": meta.get("controls"), "families": meta.get("families")}
        except FileNotFoundError:
            out[standard] = {"error": "catalog file missing"}
    return out

def _catalog():
    if _ACTIVE not in _CAT_CACHE:
        with open(STANDARDS[_ACTIVE], encoding="utf-8") as catalog_file:
            _CAT_CACHE[_ACTIVE] = json.load(catalog_file)
    return _CAT_CACHE[_ACTIVE]

def get_control(control_id):
    control = _catalog()["controls"].get(control_id)
    if not control:
        raise KeyError(f"control {control_id} not in catalog {_ACTIVE}")
    return {"id": control_id, **control}

def catalog_hash():
    body = {"standard": _ACTIVE, "controls": _catalog()["controls"]}
    return "sha256:" + hashlib.sha256(_canon_mod.content_bytes(body)).hexdigest()[:16]

def catalog_weights():
    """DoD SPRS point values from the active catalog (Rev 2 only; empty for standards without weights)."""
    return {cid: control["dod_am_weight"] for cid, control in _catalog()["controls"].items() if "dod_am_weight" in control}

def actor_types():
    """The actor types this catalog's controls are scoped to (from _meta.actor_types), or {} if the
    catalog is not applicability-tagged (all controls then apply to every actor)."""
    return _catalog().get("_meta", {}).get("actor_types", {})

# Standing release notice for review-assistance catalogs (e.g. the Texas AI pack). Any report or
# demo that runs an assessment should surface this so the not-validated status travels with output.
REVIEW_ASSISTANCE_NOTICE = (
    "NOTICE: This assessment is REVIEW ASSISTANCE ONLY. It is NOT a determination of legal "
    "compliance and NOT legal advice. Controls, statutory citations, and applicability are curated "
    "and NOT fully validated; they must be verified against the enrolled statutes and qualified "
    "legal counsel before any reliance or external use. The organization, its counsel, and its "
    "assessors remain accountable for compliance."
)

def standard_notice():
    """The release/legal notice for the active standard: the standing review-assistance banner plus
    the catalog's own disclaimer and authority statement. Reports and demos should emit this."""
    meta = _catalog().get("_meta", {})
    return {
        "standard": _ACTIVE,
        "notice": REVIEW_ASSISTANCE_NOTICE,
        "disclaimer": meta.get("disclaimer"),
        "authority": meta.get("authority"),
        "validated": False,
    }

def applicable_controls(actor=None):
    """Control ids in the active catalog that apply to `actor`, per each control's `applies_to` tag.
    A control with no `applies_to` is universal (applies to every actor). actor=None returns all."""
    controls = _catalog()["controls"]
    if actor is None:
        return sorted(controls)
    known = actor_types()
    if known and actor not in known:
        raise KeyError(f"unknown actor '{actor}' for {_ACTIVE}; choose from {sorted(known)}")
    return sorted(cid for cid, control in controls.items()
                  if control.get("applies_to") is None or actor in control["applies_to"])

def applicability_determination(actor):
    """Split the active catalog into applicable vs not-applicable for `actor`, with a written
    justification for each N/A (actor outside the control's applies_to scope). This is the
    applicability layer: an actor is never graded against provisions that do not bind it."""
    controls = _catalog()["controls"]
    known = actor_types()
    if known and actor not in known:
        raise KeyError(f"unknown actor '{actor}' for {_ACTIVE}; choose from {sorted(known)}")
    applicable, na = [], []
    for cid, control in sorted(controls.items()):
        tags = control.get("applies_to")
        if tags is None or actor in tags:
            applicable.append(cid)
        else:
            na.append({"control_id": cid, "status": "not-applicable",
                       "reason": (f"Control binds {sorted(tags)}; the assessed actor '{actor}' is "
                                  f"outside its statutory scope.")})
    return {"actor": actor, "standard": _ACTIVE,
            "applicable": applicable, "not_applicable": na,
            "counts": {"applicable": len(applicable), "not_applicable": len(na)}}

# ---------- Ingestion port: control-assessment request (control id + evidence bundle) ----------
def load_request(path):
    with open(path, encoding="utf-8") as request_file:
        return json.load(request_file)

def iter_requests(dir_):
    for filename in sorted(os.listdir(dir_)):
        if filename.endswith(".json"):
            yield load_request(os.path.join(dir_, filename))

def bundle_hash(req):
    body = json.dumps({"control_id": req.get("control_id"), "boundary": req.get("boundary"),
                       "evidence": req.get("evidence")}, sort_keys=True).encode()
    return "sha256:" + hashlib.sha256(body).hexdigest()[:16]

# ---------- Adjudicator port: determination schema + escalation-default LLM adjudication ----------
DETERMINATION_SCHEMA = {"type": "object", "properties": {
    "status": {"type": "string", "enum": ["met", "partially-met", "not-met"]},
    "unmet_objective_ids": {"type": "array", "items": {"type": "string"}},
    "gap_summary": {"type": "string"}},
    "required": ["status", "unmet_objective_ids", "gap_summary"]}

def _gemma(prompt, schema, name, concise=False):
    full_prompt = prompt + ("\nReturn ONE compact JSON object; gap_summary under 25 words." if concise else "")
    body = {"model": MODEL, "temperature": 0, "max_tokens": 640, "messages": [{"role": "user", "content": full_prompt}],
            "response_format": {"type": "json_schema", "json_schema": {"name": name, "schema": schema}}}
    response = requests.post(GEMMA, json=body, timeout=180); response.raise_for_status()
    try:
        return json.loads(response.json()["choices"][0]["message"]["content"])
    except Exception:
        return _gemma(prompt, schema, name, True) if not concise else None

# Assessment-method profile per family — mirrors the routing in flows/nist_800171_generic.md.
# Classified by family NAME (robust across revisions; the 'SA' digraph means different families in R2 vs R3).
def _method_profile(control):
    fam = (control.get("family_name") or "").lower()
    def has(*ks):
        return any(keyword in fam for keyword in ks)
    if has("risk assessment"):                                          # policy/process, not the CA family
        return "procedural"
    if has("security assessment", "assessment and authorization"):
        return "operational"
    if has("access control", "audit", "configuration", "identification",
            "communications", "comms", "information integrity", "media"):
        return "technical"
    if has("awareness", "personnel", "planning", "acquisition", "supply chain"):
        return "procedural"
    if has("incident", "maintenance", "physical"):
        return "operational"
    return "general"

_PROFILE_GUIDANCE = {
    "technical": ("This family is assessed chiefly by EXAMINING and TESTING enforcing configuration. Distinguish the "
                  "two kinds of objective. An ENFORCE/IMPLEMENT/LIMIT/PROTECT/CONTROL objective is satisfied ONLY when "
                  "the evidence shows the control CONFIGURED AND ENFORCED on the boundary (settings, policy-as-code, "
                  "scan/test output); a written policy that merely describes intent does NOT satisfy it. But a "
                  "DEFINE/SPECIFY/DOCUMENT/IDENTIFY objective (it only requires that something be defined, specified, "
                  "documented, or identified) IS satisfied by a current documented policy, SSP, or configuration that "
                  "states it; it does not additionally require enforcement evidence."),
    "procedural": ("This family is assessed chiefly by EXAMINING policy/procedure AND INTERVIEWING personnel. Treat "
                   "an objective as satisfied ONLY when a CURRENT documented policy/procedure exists AND there is "
                   "corroboration it is operative (interview notes, records of the process being performed). A policy "
                   "no one demonstrably follows does NOT satisfy the objective."),
    "operational": ("This family is assessed by confirming the process runs IN PRACTICE (examine + interview + "
                    "test/observe). Treat an objective as satisfied ONLY when the process is EVIDENCED OPERATING on "
                    "the boundary (exercise records, logs, maintenance tickets, physical-access observations). "
                    "Documented intent without evidence of operation does NOT satisfy it."),
    "general": ("Assess each objective against the assessment methods it calls for; treat it as satisfied ONLY when "
                "positively evidenced on the boundary by those methods."),
}

def adjudicate(control, req):
    """Adjudicator port. Try the comparator (deterministic) adjudicator first: when every objective
    of the control is machine-checkable from the request's `facts`, the determination is a pure
    function of configuration with no model in the loop (the honest-hybrid seam). Otherwise fall back
    to the escalation-default LLM adjudicator. The prompt is built by the connector (overridable
    seam); the call stays on the module-level `_gemma` seam (schema-constrained; tests monkeypatch
    it); a None return remains the failure contract."""
    det = _det.adjudicate_deterministic(control, req)
    if det is not None:
        return det
    prompt = CONNECTOR.adjudication_prompt(req, criteria=control)
    return _gemma(prompt, DETERMINATION_SCHEMA, "determination")

# ---------- Action/Sink port: POA&M writer + finding record ----------
def write_result(control, req, determination, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    cid = control["id"]
    unmet = set(determination.get("unmet_objective_ids", []))
    rec = {"control_id": cid, "title": control["title"], "boundary": req.get("boundary"),
           "status": determination["status"], "gap_summary": determination["gap_summary"],
           "objectives_assessed": [objective["id"] for objective in control["objectives"]],
           "unmet_objectives": [objective for objective in control["objectives"] if objective["id"] in unmet]}
    if determination["status"] == "met":
        rec["record_type"] = "finding_met"
        path = os.path.join(out_dir, f"finding_{cid}.json")
    else:
        rec["record_type"] = "poam"
        rec["weaknesses"] = rec["unmet_objectives"]
        rec["remediation"] = "TBD — address the listed weaknesses"; rec["milestone"] = "TBD"; rec["poam_status"] = "open"
        path = os.path.join(out_dir, f"poam_{cid}.json")
    # the record is evidence: it is written through a handle that is closed here rather than
    # whenever the collector happens to run
    with open(path, "w", encoding="utf-8") as record_file:
        json.dump(rec, record_file, indent=1)
    return path, rec["record_type"]

# ---------- Attestation port: REUSE the core Flow-Ledger provenance (#53) ----------
GENERIC_FLOW = os.path.join(HERE, "flows", "nist_800171_generic.md")

def active_flow_hash(path=GENERIC_FLOW):
    """Hash the actual decision-flow content, so the attestation binds the exact policy graph used."""
    with open(path, "rb") as flow_file:
        return "sha256:" + hashlib.sha256(flow_file.read()).hexdigest()[:16]

def attest(control, req, determination, flow_hash=None):
    """Attestation port — through the SDK's ledger_airgap binding (`attest_decision` computes the
    same sort_keys root hash this function always did; byte-for-byte manifest parity)."""
    return CONNECTOR.attest_decision(
        outcome=determination,
        policy_hash=flow_hash or active_flow_hash(), gate_id="nist_800171_generic@v1",
        ingestion_hashes=[bundle_hash(req)], kb_hash=catalog_hash(),
        label=f"assess:{control['id']}")


# ---------- The Connector SDK binding: all six ports, one subclassable surface ----------
class ComplianceConnector(BaseConnector):
    """The compliance adapter as a Connector SDK consumer — the second migration after the SOC
    adapter (`WazuhTriageConnector`). Ports map onto this module's domain functions, which remain
    the stable public API:

      Ingestion   = load_request / bundle_hash          Retrieval = get_control / catalog_hash
      Adjudicator = the assessor prompt below (overridable) + the schema-constrained `_gemma` seam
      Action/Sink = write_result + the OSCAL/CycloneDX emitters (emit_reports); the SDK's
                    idempotent JSONL sink stays available as emit_record
      Attestation = attest → the SDK's ledger_airgap binding
      Deferral    = FileDeferralStore under deferrals/ (this module's `_DEFER` IS the store)
    """

    def __init__(self, deferral_store=None):
        super().__init__("compliance.nist_800171", "1.0.0",
                         deferral_store=deferral_store
                         or deferral.FileDeferralStore(os.path.join(HERE, "deferrals")))

    # -- Ingestion port
    def ingest_payload(self, raw):
        return load_request(raw) if isinstance(raw, str) else dict(raw)

    def compute_ingestion_hash(self, req):
        return bundle_hash(req)

    # -- Retrieval port
    def retrieve_criteria(self, control_id):
        return get_control(control_id)

    def compute_knowledge_hash(self, kb_data=None):
        return catalog_hash()

    # -- Adjudicator port: the domain prompt (payload = the assessment request, criteria = control)
    def adjudication_prompt(self, payload, criteria=None, schema=None):
        control, req = criteria, payload
        objs = "\n".join(f"  - {objective['id']}: {objective['text']}" for objective in control["objectives"])
        ev = "\n".join(f"  - [{evidence_item.get('type', 'evidence')}] {evidence_item.get('text', '')}"
                       for evidence_item in req.get("evidence", [])) or "  (no evidence submitted)"
        profile = _method_profile(control)
        methods = ", ".join(control.get("methods", [])) or "Examine"
        return (f"You are a NIST SP 800-171 assessor evaluating control {control['id']} — {control['title']} "
                f"against the assessed boundary '{req.get('boundary', '(unspecified)')}'.\n"
                f"800-171A assessment methods for this control: {methods}.\n"
                f"{_PROFILE_GUIDANCE[profile]}\n"
                f"Assessment objectives:\n{objs}\nSubmitted evidence:\n{ev}\n\n"
                "The control is NOT MET unless the evidence POSITIVELY DEMONSTRATES each objective on the assessed "
                "boundary, using the assessment methods above. Intent-only policy without the corroboration the method "
                "requires, evidence outside the boundary, or a missing objective each mean that objective is NOT "
                "satisfied. In unmet_objective_ids list the id of EVERY objective the evidence does not positively "
                "demonstrate. status = 'met' only if that list is empty; 'partially-met' if some but not all objectives "
                "are unmet; 'not-met' if all or most objectives are unmet or the control intent is unmet. Give a "
                "one-line gap_summary.")


CONNECTOR = ComplianceConnector()

# ---------- Sink port (report emitter): standards-native OSCAL + CycloneDX (#65) ----------
from adapters.compliance import emit as _emit      # pure serialization, adapter-local; carries the Flow-Ledger provenance into each report
from adapters.compliance import rollup as _rollup  # system-level aggregation: partial SPRS + scope + rollup attestation
from adapters.compliance import deterministic_checks as _det  # comparator Adjudicator for machine-checkable objectives (honest hybrid)

def result_record(control, req, determination, manifest):
    """Normalize an adjudicated determination + its attestation manifest into an emit() record."""
    return {"control_id": control["id"], "title": control["title"], "boundary": req.get("boundary"),
            "status": determination["status"], "gap_summary": determination.get("gap_summary", ""),
            "unmet_objective_ids": determination.get("unmet_objective_ids", []), "manifest": manifest}

def emit_reports(records, fmt="both", out_dir=None):
    """Sink: serialize a batch of assessment records to the chosen standard(s), each schema-validated.
    fmt in {oscal, cyclonedx, both}; OSCAL emits an Assessment-Results + POA&M pair."""
    return _emit.emit(records, fmt=fmt, out_dir=out_dir)

def rollup_report(records, scope_meta, out_dir=None, fmt="both"):
    """System-level Sink: partial SPRS score + assessment scope + a rollup attestation whose inputs are
    the per-control manifest hashes, then emit the standard(s) with the rollup embedded in the OSCAL AR."""
    weights = catalog_weights()
    if weights:
        sprs = _rollup.sprs_partial(records, weights)
    else:                                                       # e.g. Rev 3 — not scored by the DoD methodology
        sprs = {"applicable": False, "standard": active_standard(),
                "reason": ("SPRS scoring is defined by the DoD Assessment Methodology for NIST 800-171 Rev 2 "
                           "only; standard '%s' is not SPRS-scored." % active_standard())}
    scope = _rollup.build_scope(scope_meta)
    manifest, summary = _rollup.system_attestation(records, sprs, scope, catalog_hash())
    emitted = _emit.emit(records, fmt=fmt, out_dir=out_dir,
                         rollup={"sprs": sprs, "scope": scope, "attestation": manifest})
    summary_path = _rollup.write_summary(sprs, scope, manifest, summary, out_dir) if out_dir else None
    return {"sprs": sprs, "scope": scope, "rollup_manifest": manifest["manifest_hash"],
            "bound_control_manifests": manifest["ingestion_hashes"], "summary_path": summary_path,
            "emitted": {format_name: {"valid": emission["valid"], "n_errors": len(emission["errors"]), "path": emission["path"]}
                        for format_name, emission in emitted.items()}}

# ---------- Deferral port wiring: HITL review + missing-evidence discovery ----------
# The module global is the swap seam (tests replace it); it is initialized to the CONNECTOR's own
# store, so the SDK surface and the module functions share one deferral backend by default.
_DEFER = CONNECTOR.deferrals

def sufficient_evidence(req):
    """v1: an empty evidence bundle is insufficient — triggers the discovery loop."""
    return bool(req.get("evidence"))

def defer_for_review(control, req, determination, reason="borderline / compensating-control — senior review"):
    """HITL: attest the AI determination FIRST (immutable), THEN defer for human review."""
    ai_prov = attest(control, req, determination)
    unit = f"assess:{control['id']}:{bundle_hash(req)}"
    _DEFER.defer(unit, reason=f"human_review: {reason}",
                 state={"flow": "nist_800171_access_control", "control_id": control["id"], "boundary": req.get("boundary")},
                 prior_output={"determination": determination, "ai_provenance": ai_prov})
    return {"unit_id": unit, "ai_status": determination["status"], "ai_manifest": ai_prov["manifest_hash"], "status": "pending_review"}

def resolve_review(unit_id, new_status, unmet_objective_ids, actor, rationale, out_dir):
    """Auditor resumes a review → attest the OVERRIDE as a superseding commit + write the final record."""
    rec = _DEFER.resume(unit_id, resolution={"status": new_status, "actor": actor}, actor=actor)
    ai_prov = rec["prior_output"]["ai_provenance"]           # the immutable AI manifest
    ai_det = rec["prior_output"]["determination"]
    control = get_control(rec["state"]["control_id"])
    final_det = {"status": new_status, "unmet_objective_ids": unmet_objective_ids,
                 "gap_summary": f"HUMAN OVERRIDE ({actor}): {rationale}. AI concluded '{ai_det['status']}'."}
    ov = ledger_airgap.override_manifest(ai_prov, overrider_id=actor, rationale=rationale,
                                         new_root_hex=hashlib.sha256(_canon_mod.content_bytes(final_det)).hexdigest())
    unmet = set(unmet_objective_ids)
    out = {"control_id": control["id"], "title": control["title"], "final_status": new_status,
           "gap_summary": final_det["gap_summary"],
           "unmet_objectives": [objective for objective in control["objectives"] if objective["id"] in unmet],
           "override": {"actor": actor, "rationale": rationale, "ai_original_status": ai_det["status"],
                        "ai_manifest": ai_prov["manifest_hash"], "override_manifest": ov["manifest_hash"],
                        "supersedes": ov["supersedes"]}}
    os.makedirs(out_dir, exist_ok=True)
    kind = "finding" if new_status == "met" else "poam"
    path = os.path.join(out_dir, f"{kind}_{control['id']}_overridden.json")
    with open(path, "w", encoding="utf-8") as record_file:
        json.dump(out, record_file, indent=1)
    return {"unit_id": unit_id, "ai_status": ai_det["status"], "final_status": new_status, "overrider": actor,
            "ai_manifest": ai_prov["manifest_hash"][:16], "override_manifest": ov["manifest_hash"][:16],
            "supersedes_ai": ov["supersedes"] == ai_prov["manifest_hash"], "record": os.path.relpath(path, HERE)}

def translate_missing(control, unmet_ids=None):
    """Translation layer (Gap 1): turn a control + its unmet objectives into a catalog-driven,
    objective-specific evidence request. unmet_ids=None means the whole control (e.g. an empty bundle)."""
    targets = set(unmet_ids) if unmet_ids else {objective["id"] for objective in control["objectives"]}
    requests = [{"objective_id": objective["id"], "objective": objective["text"],
                 "ask": objective.get("discovery_query", "Provide evidence that %s." % objective["text"])}
                for objective in control["objectives"] if objective["id"] in targets]
    return {"control_id": control["id"], "evidence_types": control.get("evidence_types", []),
            "requests": requests}

def defer_for_evidence(control, req, missing=None, unmet_ids=None):
    """Discovery: evidence insufficient → route a catalog-driven evidence request (deferred), do NOT fail.
    If `missing` is not given it is GENERATED from the catalog Translation layer (evidence_types +
    per-objective asks); passing a string still works for callers that want a hand-written ask."""
    if missing is None:
        missing = translate_missing(control, unmet_ids)
    reason = missing if isinstance(missing, str) else "%d objective(s)" % len(missing["requests"])
    unit = f"assess:{control['id']}:{bundle_hash(req)}"
    _DEFER.defer(unit, reason=("request_evidence: %s" % reason)[:200],
                 state={"flow": "nist_800171_access_control", "control_id": control["id"], "boundary": req.get("boundary")},
                 prior_output={"request": missing, "objective_ids": [objective["id"] for objective in control["objectives"]]})
    return {"unit_id": unit, "status": "pending_evidence", "request": missing}

def resolve_evidence(unit_id, new_evidence, out_dir):
    """Client uploads the requested evidence → resume → re-adjudicate with the new bundle."""
    rec = _DEFER.resume(unit_id, resolution={"evidence_received": True}, actor="client")
    control = get_control(rec["state"]["control_id"])
    req = {"control_id": control["id"], "boundary": rec["state"]["boundary"], "evidence": new_evidence}
    det = adjudicate(control, req)
    if det is None:
        return {"unit_id": unit_id, "error": "adjudication failed"}
    path, rt = write_result(control, req, det, out_dir)
    prov = attest(control, req, det)
    return {"unit_id": unit_id, "status": det["status"], "record": rt, "manifest": prov["manifest_hash"][:16]}
