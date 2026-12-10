/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Crystal Warden Supply Chain Labs LLC */

/**
 * @file
 *   The cFS app as an enforcement point of policy distribution. See prismpath_app_dist.h.
 *
 * Storage is static or the caller's PP_AppDist_t. Nothing is allocated.
 */
#include <stddef.h>
#include <string.h>

#include "prismpath_app_dist.h"
#include "prismpath_app_layout.h"

/* the cfs.table the core reads is this struct's bytes before ImageSig, member for member */
_Static_assert(offsetof(PP_PolicyTable_t, ImageSig) == PP_CFS_TABLE_MAX, "a cfs.table body is the table before ImageSig");
_Static_assert(offsetof(PP_PolicyTable_t, ImageLen) == PP_CFS_OFF_IMAGE_LEN, "ImageLen");
_Static_assert(offsetof(PP_PolicyTable_t, RuleCount) == PP_CFS_OFF_RULE_COUNT, "RuleCount");
_Static_assert(offsetof(PP_PolicyTable_t, ContractCause) == PP_CFS_OFF_CONTRACT, "ContractCause");
_Static_assert(offsetof(PP_PolicyTable_t, NoMatchCause) == PP_CFS_OFF_NOMATCH, "NoMatchCause");
_Static_assert(offsetof(PP_PolicyTable_t, Version) == PP_CFS_OFF_VERSION, "Version");
_Static_assert(offsetof(PP_PolicyTable_t, CoreLen) == PP_CFS_OFF_CORE_LEN, "CoreLen");
_Static_assert(offsetof(PP_PolicyTable_t, FlowJsonLen) == PP_CFS_OFF_FLOW_LEN, "FlowJsonLen");
_Static_assert(offsetof(PP_PolicyTable_t, Rules) == PP_CFS_OFF_RULES, "Rules");
_Static_assert(offsetof(PP_PolicyTable_t, Image) == PP_CFS_OFF_IMAGE, "Image");
_Static_assert(offsetof(PP_PolicyTable_t, Core) == PP_CFS_OFF_CORE, "Core");
_Static_assert(offsetof(PP_PolicyTable_t, FlowJson) == PP_CFS_OFF_FLOW, "FlowJson");
_Static_assert(PRISMPATH_APP_MAX_RULES == PP_CFS_RULES_MAX && PRISMPATH_APP_IMAGE_MAX == PP_CFS_IMAGE_MAX &&
                   PRISMPATH_APP_CORE_MAX == PP_CFS_CORE_MAX && PRISMPATH_APP_FLOW_MAX == PP_CFS_FLOW_MAX,
               "the table's bounds are the core's");
_Static_assert(PRISMPATH_APP_FIELD_COUNT <= PP_LAYOUT_FIELDS, "the layout fits the core's");

/* OSAL limits a file name to 19 characters */
const char *const PP_AppDistFiles[3 + PP_APP_COPY_PARTS] = {
    "active.ppd", "previous.ppd", "staged.ppd", "install.ppd", "rates.ppd", "floor.ppd", "fallback.ppd", "ceiling.ppd",
    "anchor.ppd",
};

static const int    k_SmallPart[PP_APP_SMALL_PARTS] = {PP_PART_COUNTER, PP_PART_TRUST, PP_PART_FLOOR, PP_PART_PENDING};
static const size_t k_SmallCap[PP_APP_SMALL_PARTS]  = {64, 8576, 192, 128};
static const int    k_FilePart[3] = {PP_PART_ACTIVE, PP_PART_PREVIOUS, PP_PART_STAGED};
/* the parts the core copies (PP_PART_COPIED): a file each and the second Critical Data Store area (IS9, IS10) */
static const int    k_CopyPart[PP_APP_COPY_PARTS] = {PP_PART_INSTALL, PP_PART_RATES, PP_PART_SET_FLOOR,
                                                     PP_PART_SET_FALLBACK, PP_PART_SET_CEILING, PP_PART_ANCHOR};
static const size_t k_CopyCap[PP_APP_COPY_PARTS] = {1024, PP_APP_RATES_BYTES, PP_APP_SET_BYTES, PP_APP_SET_BYTES,
                                                     PP_APP_SET_BYTES, PP_APP_ANCHOR_BYTES};
_Static_assert(64 + 8576 + 192 + 128 == PP_APP_SMALL_BYTES, "the record's parts");

static size_t SmallAt(int K)
{
    size_t at = 0;
    int    i;

    for (i = 0; i < K; i++)
    {
        at += k_SmallCap[i];
    }
    return at;
}

static size_t CopyAt(int K)
{
    size_t at = 0;
    int    i;

    for (i = 0; i < K; i++)
    {
        at += k_CopyCap[i];
    }
    return at;
}

static const uint8_t k_Zero64[64];
static const uint8_t k_Garbage[3] = {'P', 'P', 'D'}; /* bytes that are no part: a part present that does not read */

/* a release's part on file is its table's image attestation, then the part */
static uint8_t    s_File[64 + PP_PART_PACKED_MAX];
static pp_durable s_Saved;

/* ----------------------------------------------------------------- the step's records */
static void Collect(PP_AppDist_t *D)
{
    size_t k;

    for (k = 0; k < D->Pep.n_out && D->Step.N < PP_APP_OUTBOX; k++)
    {
        memcpy(D->Step.Record[D->Step.N], D->Pep.out[k], D->Pep.out_len[k]);
        D->Step.Len[D->Step.N++] = D->Pep.out_len[k];
    }
    D->Pep.n_out = 0;
}

static void Begin(PP_AppDist_t *D, long long Now)
{
    memset(&D->Step, 0, sizeof(D->Step));
    D->Now = Now;
}

static void End(PP_AppDist_t *D)
{
    if (D->Pep.held != D->WasHeld)
    {
        D->Step.HoldBegan = D->Pep.held;
        D->Step.HoldEnded = !D->Pep.held;
        D->WasHeld        = D->Pep.held;
    }
}

/* ----------------------------------------------------------------- the stores */
static const uint8_t *ReleaseSig(const PP_AppDist_t *D, int Part)
{
    if (Part == PP_PART_ACTIVE)
    {
        return D->Switching ? D->NextActiveSig : D->ActiveSig;
    }
    if (Part == PP_PART_PREVIOUS)
    {
        return D->Switching ? D->NextPreviousSig : D->PreviousSig;
    }
    return k_Zero64;
}

/* The record to both its copies, the Critical Data Store and its file: 0 when both took */
static int SaveRecordCopies(PP_AppDist_t *D)
{
    int cds  = D->Store.SaveRecord(D->Store.Ctx);
    int file = D->Store.WriteFile(D->Store.Ctx, PP_APP_RECORD_FILE, &D->Record, sizeof(D->Record));

    return cds == 0 && file == 0 ? 0 : -1;
}

/* pp_persist_fn: each part the core says changed, whole, to its store; the record and the copy area once each.
 * Answers 0, or -1 when a part did not pack or a write did not take, so the core does not act on an override or an
 * operator's allow it saved first (AF8, OP3, OP4). */
static int Persist(void *Ctx, const pp_durable *Durable, int Parts)
{
    PP_AppDist_t *D      = (PP_AppDist_t *)Ctx;
    int           record = 0;
    int           copy   = 0;
    int           failed = 0;
    int           k;

    for (k = 0; k < PP_APP_SMALL_PARTS; k++)
    {
        if (Parts & k_SmallPart[k])
        {
            D->Record.Len[k] = (uint32_t)pp_durable_pack(Durable, k_SmallPart[k], D->Record.Bytes + SmallAt(k),
                                                         k_SmallCap[k]);
            failed |= D->Record.Len[k] == 0u;
            record = 1;
        }
    }
    for (k = 0; k < 3; k++)
    {
        if (Parts & k_FilePart[k])
        {
            size_t n = pp_durable_pack(Durable, k_FilePart[k], s_File + 64, sizeof(s_File) - 64);
            memcpy(s_File, ReleaseSig(D, k_FilePart[k]), 64);
            if (n == 0 || D->Store.WriteFile(D->Store.Ctx, PP_AppDistFiles[k], s_File, 64 + n) != 0)
            {
                failed = 1;
            }
        }
    }
    for (k = 0; k < PP_APP_COPY_PARTS; k++)
    {
        if (Parts & k_CopyPart[k])
        {
            size_t n = pp_durable_pack(Durable, k_CopyPart[k], D->Copy.Bytes + CopyAt(k), k_CopyCap[k]);
            D->Copy.Len[k] = (uint32_t)n;
            if (n == 0 || D->Store.WriteFile(D->Store.Ctx, PP_AppDistFiles[3 + k], D->Copy.Bytes + CopyAt(k), n) != 0)
            {
                failed = 1;
            }
            copy = 1;
        }
    }
    if (record)
    {
        D->Record.Magic = PP_APP_RECORD_MAGIC;
        D->Record.Size  = (uint32_t)sizeof(D->Record);
        failed |= SaveRecordCopies(D) != 0;
    }
    if (copy)
    {
        D->Copy.Magic = PP_APP_COPY_MAGIC;
        D->Copy.Size  = (uint32_t)sizeof(D->Copy);
        failed |= D->Store.SaveCopy(D->Store.Ctx) != 0;
    }
    return failed ? -1 : 0;
}

int PP_AppDist_SaveRun(PP_AppDist_t *D)
{
    D->Record.Magic = PP_APP_RECORD_MAGIC;
    D->Record.Size  = (uint32_t)sizeof(D->Record);
    return SaveRecordCopies(D);
}

/* ----------------------------------------------------------------- the runtime: the kernel */
static const uint8_t *TableOf(const pp_release *Release, uint8_t BodySha[32])
{
    size_t k;

    for (k = 0; k < Release->n; k++)
    {
        if (Release->held[k].envelope.artifact == PP_ART_CFS_TABLE && Release->held[k].body_len == PP_CFS_TABLE_MAX)
        {
            if (BodySha != NULL)
            {
                memcpy(BodySha, Release->held[k].envelope.body_sha256, 32);
            }
            return pp_held_body((pp_release *)Release, k);
        }
    }
    return NULL;
}

/* pp_runtime_fn: the kernel decides with the active release's table, or with nothing. A fallback policy is held by
 * the core, which decides under it; the kernel holds only a release's table. */
static void Runtime(void *Ctx, const pp_release *Active, const pp_statement *Fallback)
{
    PP_AppDist_t  *D = (PP_AppDist_t *)Ctx;
    const uint8_t *body;

    (void)Fallback;
    body = Active != NULL ? TableOf(Active, D->ActiveDigest) : NULL;
    if (body == NULL)
    {
        PP_Kernel_Deactivate();
        return;
    }
    memset(&D->Active, 0, sizeof(D->Active));
    memcpy(&D->Active, body, PP_CFS_TABLE_MAX);
    memcpy(D->Active.ImageSig, ReleaseSig(D, PP_PART_ACTIVE), 64);
    if (PP_Kernel_Activate(&D->Active) != 0)
    {
        PP_Kernel_Deactivate(); /* V11 ran the kernel's check, so this does not happen; if it did, nothing decides */
    }
}

/* V11 on cfs: the kernel's own check of a table, beyond the core's header checks (section 3) */
static uint8_t TableCheck(void *Ctx, const uint8_t *Body, size_t Len)
{
    static PP_PolicyTable_t table;
    int                     rc;

    (void)Ctx;
    if (Len != PP_CFS_TABLE_MAX)
    {
        return 69; /* image:truncated-header */
    }
    memset(&table, 0, sizeof(table));
    memcpy(&table, Body, Len);
    rc = PP_Kernel_Check(&table);
    return (uint8_t)rc;
}

/* ----------------------------------------------------------------- RC4: the install statements of the run */
/* one install statement to install.jsonl, an install.trust with its seq */
static int LogStatement(PP_AppDist_t *D, const uint8_t *Sealed, size_t SealedLen, const uint8_t *Body, size_t BodyLen,
                        uint8_t EnvelopeId[32])
{
    static pp_envelope envelope;
    const uint8_t     *bytes = NULL;
    size_t             len   = 0;
    pp_entry           entries[PP_MAX_ENTRIES];
    size_t             n = 0;

    if (pp_unseal(Sealed, SealedLen, &bytes, &len, entries, &n) != 0 || pp_read_envelope(bytes, len, &envelope) != 0)
    {
        return -1; /* the core applied it, so it read: this does not happen */
    }
    memcpy(EnvelopeId, envelope.envelope_id, 32);
    if (D->Io == NULL)
    {
        return 0;
    }
    return PP_Run_Install(&D->Record.Run, D->Io, Sealed, SealedLen, Body, BodyLen,
                          envelope.artifact == PP_ART_INSTALL_TRUST, (int64_t)envelope.seq);
}

/* pp_config.applied: an install statement the core applied, durable and before its event */
static void Applied(void *Ctx, const uint8_t *Sealed, size_t SealedLen, const uint8_t *Body, size_t BodyLen)
{
    PP_AppDist_t *D = (PP_AppDist_t *)Ctx;
    uint8_t       id[32];

    if (LogStatement(D, Sealed, SealedLen, Body, BodyLen, id) != 0)
    {
        D->Step.RunError = 1;
        return;
    }
    if (D->Starting)
    {
        if (D->NSeen < PP_APP_SEEN_MAX)
        {
            memcpy(D->Seen[D->NSeen++], id, 32);
        }
        return; /* the caller saves the record once the start is done */
    }
    (void)PP_AppDist_SaveRun(D);
}

/* a new run's install.jsonl: every install set the core holds that this start did not apply already */
static void SeedSets(PP_AppDist_t *D)
{
    int k;

    for (k = 0; k < PP_SETS; k++)
    {
        const pp_install_set *set = &D->Pep.d.sets[k];
        const pp_statement   *st  = &set->held;
        const uint8_t        *body;
        size_t                len = 0;
        size_t                j;
        int                   seen = 0;
        uint8_t               id[32];

        if (!D->Pep.d.has_install || !D->Pep.d.install.sets[k].held || D->Pep.set_lost[k] || !set->has_held)
        {
            continue;
        }
        for (j = 0; j < D->NSeen; j++)
        {
            seen |= memcmp(D->Seen[j], st->envelope.envelope_id, 32) == 0;
        }
        body = pp_statement_bytes(st, &len);
        if (!seen && LogStatement(D, st->sealed, st->sealed_len, body, len, id) != 0)
        {
            D->Step.RunError = 1;
        }
    }
}

/* ----------------------------------------------------------------- the frames */
/* frames.admit_through_v8: the sealed envelope verified with no body, V9's body mismatch the only refusal that means it
 * passed V2 to V8 (B9) */
static uint8_t Admit(void *Ctx, const uint8_t *Sealed, size_t Len, long long *BodySize, uint8_t BodySha[32],
                     int *TrustBounded)
{
    static pp_pep     view;
    static pp_verdict verdict;
    PP_AppDist_t     *D = (PP_AppDist_t *)Ctx;

    pp_pep_view(&D->Pep, &view);
    pp_verify(Sealed, Len, (const uint8_t *)"", 0, &D->Pep.d.trust, &view, D->Now, &verdict);
    if (D->Pep.locked && !(verdict.has_envelope && verdict.envelope.artifact >= PP_ART_INSTALL_FLOOR &&
                           verdict.envelope.artifact <= PP_ART_OPERATOR_ANSWER))
    {
        return PP_CAUSE_FLOOR_LOST; /* Q5: a locked PEP admits no release, and still takes install statements and
                                       answers */
    }
    if (verdict.cause == 0 || (verdict.cause == PP_CAUSE_BODY_MISMATCH && verdict.envelope.body_size > 0))
    {
        *BodySize = verdict.envelope.body_size;
        memcpy(BodySha, verdict.envelope.body_sha256, 32);
        *TrustBounded = verdict.trust_bounded;
        return 0;
    }
    return verdict.cause;
}

/* ----------------------------------------------------------------- the switch, through the table service */
/* Load the table of `Target` with `Sig` through the table service, whose validation holds it to the switch being
 * made. 0 when the table service took it; the core is then asked to make the switch at the same `now`. */
static int Switch(PP_AppDist_t *D, const pp_release *Target, const uint8_t Sig[64], int Rollback)
{
    uint8_t        body_sha[32], digest[32];
    const uint8_t *body = TableOf(Target, body_sha);
    int            rc;

    if (body == NULL)
    {
        return -1;
    }
    memset(&D->PendingTable, 0, sizeof(D->PendingTable));
    memcpy(&D->PendingTable, body, PP_CFS_TABLE_MAX);
    memcpy(D->PendingTable.ImageSig, Sig, 64);
    rc = PP_Run_CheckTable(&D->Keys, &D->PendingTable, body_sha, digest);
    if (rc != 0)
    {
        /* the run could not attest the image this table decides with: refused, and the release stays staged */
        pp_pep_refuse(&D->Pep, (uint8_t)rc, D->Now);
        Collect(D);
        D->Step.TableCause = (uint8_t)rc;
        return -1;
    }
    D->Pending         = 1;
    D->PendingRollback = Rollback;
    memcpy(D->PendingStream, Target->stream, sizeof(D->PendingStream));
    D->PendingSeq = Target->seq;
    memcpy(D->PendingPolicy, Target->policy_sha256, 32);
    rc         = D->Store.LoadTable(D->Store.Ctx, &D->PendingTable);
    D->Pending = 0;
    if (rc != 0)
    {
        D->Step.TableBusy = 1; /* the table service kept what it held, and so does the core */
        return -1;
    }
    return 0;
}

int PP_AppDist_LoadActive(PP_AppDist_t *D)
{
    int rc;

    if (!D->Started || !PP_Kernel_Active())
    {
        return -1;
    }
    D->PendingTable = D->Active;
    D->Pending      = 2;
    rc              = D->Store.LoadTable(D->Store.Ctx, &D->PendingTable);
    D->Pending      = 0;
    return rc;
}

int PP_AppDist_ValidateTable(PP_AppDist_t *D, const PP_PolicyTable_t *Table)
{
    int rc;

    if (!D->Pending)
    {
        return PP_CAUSE_NOT_STAGED; /* no envelope admits it: only a switch the core is making is loaded */
    }
    if (memcmp(Table, &D->PendingTable, sizeof(*Table)) != 0)
    {
        return PP_CAUSE_BODY_MISMATCH;
    }
    rc = PP_Kernel_Check(Table);
    if (rc != 0 || D->Pending == 2)
    {
        return rc; /* 2: the table that decides now, shown again after a start */
    }
    return D->PendingRollback ? pp_pep_rollback_check(&D->Pep, D->Now)
                              : pp_pep_commit_check(&D->Pep, D->PendingStream, D->PendingSeq, D->PendingPolicy, D->Now);
}

static void CommitNamed(PP_AppDist_t *D, const uint8_t *Frame, size_t Len, const uint8_t Sig[64])
{
    static const uint8_t zero[32];
    const pp_durable    *d = &D->Pep.d;
    char                 stream[PP_STREAM_MAX + 1];
    long long            seq;
    uint8_t              policy[32];
    uint8_t              cause;

    pp_pep_tick(&D->Pep, 0, D->Now); /* the expiry check first, so the answers below are made at one state */
    Collect(D);
    if (!d->has_staged || (Frame != NULL && !pp_frame_names(Frame, Len, d->staged.stream, d->staged.seq,
                                                            d->staged.policy_sha256)))
    {
        pp_pep_commit(&D->Pep, "", 0, zero, 0, 0, D->Now); /* C1: names nothing staged */
        Collect(D);
        return;
    }
    memcpy(stream, d->staged.stream, sizeof(stream));
    seq = d->staged.seq;
    memcpy(policy, d->staged.policy_sha256, 32);
    cause = pp_pep_commit_check(&D->Pep, stream, seq, policy, D->Now);
    if (cause != 0 || Switch(D, &d->staged, Sig, 0) != 0)
    {
        if (cause != 0)
        {
            pp_pep_commit(&D->Pep, stream, seq, policy, 0, 0, D->Now); /* the refusal the check answered */
            Collect(D);
        }
        return;
    }
    D->Switching = 1;
    memcpy(D->NextActiveSig, Sig, 64);
    memcpy(D->NextPreviousSig, D->ActiveSig, 64);
    pp_pep_commit(&D->Pep, stream, seq, policy, 0, 0, D->Now);
    Collect(D);
    if (d->has_active && d->active.seq == seq && memcmp(d->active.policy_sha256, policy, 32) == 0)
    {
        memcpy(D->ActiveSig, D->NextActiveSig, 64);
        memcpy(D->PreviousSig, D->NextPreviousSig, 64);
    }
    D->Switching = 0;
}

/* ----------------------------------------------------------------- provisioning */
static int Provision(PP_AppDist_t *D, const PP_AppDistConfig_t *Cfg, int Bring, long long Now)
{
    static pp_trust          anchor;
    static pp_install_anchor install;
    pp_brought               brought[PP_APP_BROUGHT_MAX];
    char                     stream[PP_STREAM_MAX + 1];
    pp_target                target;
    size_t                   n = 0;
    size_t                   k;

    if (Cfg->Anchor == NULL ||
        pp_read_anchor(Cfg->Anchor, Cfg->AnchorLen, &anchor, &install, stream, &target, D->Step.Fingerprint) != 0 ||
        target != PP_TGT_CFS)
    {
        return -1;
    }
    for (k = 0; Bring && k < Cfg->NBrought && k < PP_APP_BROUGHT_MAX; k++)
    {
        brought[n].sealed     = Cfg->Brought[k].Sealed;
        brought[n].sealed_len = Cfg->Brought[k].SealedLen;
        brought[n].body       = Cfg->Brought[k].Body;
        brought[n].body_len   = Cfg->Brought[k].BodyLen;
        n++;
    }
    if (pp_pep_provision_install(&D->Pep, &anchor, install.present ? &install : NULL, stream, brought, n, Now) != 0)
    {
        return -1;
    }
    D->Step.Provisioned = 1;
    Collect(D);
    return 0;
}

/* ----------------------------------------------------------------- start */
static void ReadPart(PP_AppDist_t *D, int Part, const uint8_t *Bytes, size_t Len, int *Read)
{
    if (!*Read && Bytes != NULL && Len > 0)
    {
        *Read = pp_durable_unpack(&s_Saved, Part, Bytes, Len) == 0;
    }
    (void)D;
}

static void CeilingTriggered(void *Ctx, const pp_ceiling_event *Event)
{
    PP_AppDist_t *D = (PP_AppDist_t *)Ctx;
    if (D != NULL && Event != NULL)
    {
        D->Step.HasCeilingEvent  = 1;
        D->Step.LastCeilingEvent = *Event;
    }
}

int PP_AppDist_Start(PP_AppDist_t *D, const PP_AppDistConfig_t *Cfg, int Record, int Copy, uint32_t NowMs,
                     long long Now)
{
    static char doc[1024];
    size_t      doc_len;
    int         held = 0; /* the parts of which a store held a copy, read or not */
    int         k;

    Begin(D, Now);
    (void)NowMs;
    D->Starting = 1;
    D->NSeen    = 0;
    D->CommandMid = Cfg->CommandMid; /* OP3: what a kept command must be for an answer `allow` to send it */
    D->CommandMin = Cfg->CommandMin;
    D->CommandMax = Cfg->CommandMax;
    D->Started = 0;
    D->Due     = 0;
    D->Pending = 0;
    /* AF10: the layout the app was built with, and its document's hash, which is also the domain (CL4) */
    memset(&D->Layout, 0, sizeof(D->Layout));
    for (k = 0; k < PRISMPATH_APP_FIELD_COUNT; k++)
    {
        pp_layout_field *f = &D->Layout.fields[D->Layout.n++];
        int32_t          lo, hi;
        uint32_t         stale;
        f->role  = (uint8_t)PP_Kernel_FieldRole(k, Cfg->MonitorStale, &lo, &hi, &stale);
        f->reg   = (uint16_t)k;
        f->min   = lo;
        f->max   = hi;
        f->stale = stale;
    }
    doc_len = PP_Kernel_LayoutDocument(Cfg->MonitorStale, doc, sizeof(doc));
    pp_sha256((const uint8_t *)doc, doc_len, D->Layout.sha256);
    memset(&D->Config, 0, sizeof(D->Config));
    D->Config.kind        = PP_TGT_CFS;
    D->Config.expiry_hold = Cfg->ExpiryResponse == PP_EXPIRY_HOLD;
    D->Config.has_clock   = 1;
    memcpy(D->Config.instance_seed, Cfg->InstanceSeed, 32);
    D->Config.layout     = &D->Layout;
    D->Config.has_domain = 1;
    memcpy(D->Config.domain_sha256, D->Layout.sha256, 32);
    D->Config.persist     = Persist;
    D->Config.runtime     = Runtime;
    D->Config.context     = D;
    D->Config.table_check       = TableCheck;
    D->Config.applied           = Applied;
    D->Config.ceiling_triggered = CeilingTriggered;

    /* the durable state from its stores: the record's parts, the release files, each install part from its first
     * copy that reads */
    if (Record != PP_APP_STORE_READ)
    {
        /* the record's second copy, which a power on reset keeps: it stands in for a store that does not hold one
         * that reads, and a copy that does not read either leaves the record lost */
        static PP_AppRecord_t file;
        int32_t               n = D->Store.ReadFile(D->Store.Ctx, PP_APP_RECORD_FILE, &file, sizeof(file));
        if (n == (int32_t)sizeof(file) && file.Magic == PP_APP_RECORD_MAGIC && file.Size == sizeof(file) &&
            PP_Run_StateValid(&file.Run))
        {
            memcpy(&D->Record, &file, sizeof(file));
            Record = PP_APP_STORE_READ;
        }
        else if (n >= 0)
        {
            Record = PP_APP_STORE_LOST;
        }
    }
    D->RecordRead = Record == PP_APP_STORE_READ;
    memset(&s_Saved, 0, sizeof(s_Saved));
    memset(D->ActiveSig, 0, 64);
    memset(D->PreviousSig, 0, 64);
    for (k = 0; k < PP_APP_SMALL_PARTS; k++)
    {
        if (Record == PP_APP_STORE_READ && D->Record.Len[k] > 0u && D->Record.Len[k] <= k_SmallCap[k])
        {
            (void)pp_durable_unpack(&s_Saved, k_SmallPart[k], D->Record.Bytes + SmallAt(k), D->Record.Len[k]);
            held |= k_SmallPart[k];
        }
        else if (Record == PP_APP_STORE_LOST)
        {
            (void)pp_durable_unpack(&s_Saved, k_SmallPart[k], k_Garbage, sizeof(k_Garbage));
            held |= k_SmallPart[k];
        }
        else
        {
            (void)pp_durable_unpack(&s_Saved, k_SmallPart[k], NULL, 0);
        }
    }
    for (k = 0; k < 3; k++)
    {
        int32_t n = D->Store.ReadFile(D->Store.Ctx, PP_AppDistFiles[k], s_File, sizeof(s_File));
        held |= n >= 0 ? k_FilePart[k] : 0;
        if (n < 0)
        {
            (void)pp_durable_unpack(&s_Saved, k_FilePart[k], NULL, 0);
        }
        else if (n <= 64 || pp_durable_unpack(&s_Saved, k_FilePart[k], s_File + 64, (size_t)n - 64u) != 0)
        {
            (void)pp_durable_unpack(&s_Saved, k_FilePart[k], k_Garbage, sizeof(k_Garbage));
        }
        else if (k < 2)
        {
            memcpy(k == 0 ? D->ActiveSig : D->PreviousSig, s_File, 64);
        }
    }
    for (k = 0; k < PP_APP_COPY_PARTS; k++)
    {
        int     read = 0, present = 0;
        int32_t n    = D->Store.ReadFile(D->Store.Ctx, PP_AppDistFiles[3 + k], s_File, sizeof(s_File));
        int     second = Copy == PP_APP_STORE_READ && D->Copy.Len[k] > 0u && D->Copy.Len[k] <= k_CopyCap[k];
        if (k_CopyPart[k] == PP_PART_ANCHOR)
        {
            /* SI3: the anchor copy whose witness counts with the highest gen, never merely the first that reads */
            const uint8_t *copies[2] = {n > 0 ? s_File : NULL, second ? D->Copy.Bytes + CopyAt(k) : NULL};
            size_t         lens[2]   = {n > 0 ? (size_t)n : 0u, second ? D->Copy.Len[k] : 0u};
            present                  = n >= 0 || Copy != PP_APP_STORE_ABSENT;
            if (copies[0] != NULL || copies[1] != NULL)
            {
                read = pp_durable_unpack_anchor(&s_Saved, copies, lens, 2, Cfg->InstanceSeed) == 0;
            }
            if (!read)
            {
                (void)pp_durable_unpack(&s_Saved, k_CopyPart[k], present ? k_Garbage : NULL,
                                        present ? sizeof(k_Garbage) : 0);
            }
            held |= present ? k_CopyPart[k] : 0;
            continue;
        }
        if (n >= 0)
        {
            present = 1;
            ReadPart(D, k_CopyPart[k], s_File, (size_t)n, &read);
        }
        if (Copy != PP_APP_STORE_ABSENT)
        {
            present = 1;
        }
        if (second)
        {
            ReadPart(D, k_CopyPart[k], D->Copy.Bytes + CopyAt(k), D->Copy.Len[k], &read);
        }
        if (!read)
        {
            (void)pp_durable_unpack(&s_Saved, k_CopyPart[k], present ? k_Garbage : NULL, present ? sizeof(k_Garbage) : 0);
        }
        held |= present ? k_CopyPart[k] : 0;
    }
    /* P1, IS9, IS10: an anchor part neither copy holds, beside a part a store holds, was lost: the PEP is locked and
     * keeps its marks, and is never provisioned again over what it holds as if it never was */
    pp_durable_held(&s_Saved, held);
    if (Record == PP_APP_STORE_ABSENT && s_Saved.provisioned)
    {
        /* a provisioned app that finds no copy of its record beside its files lost it: its floor, trust store and
         * counter are lost, and the mission's response to a lost floor applies (Q5) */
        Record = PP_APP_STORE_LOST;
    }
    if (Record != PP_APP_STORE_READ)
    {
        PP_Run_Init(&D->Record.Run); /* a new run, as a store that held none or one that does not read begins */
        memset(D->Record.Len, 0, sizeof(D->Record.Len));
        if (D->Io != NULL && PP_Run_Begin(D->Io) != 0)
        {
            D->Step.RunError = 1;
        }
    }
    else if (D->Io != NULL)
    {
        (void)PP_Run_Recover(&D->Record.Run, D->Io); /* before the core opens, so a statement it applies follows */
    }

    if (Record == PP_APP_STORE_LOST && Cfg->LostFloor == PP_LOST_FLOOR_MINIMUM)
    {
        /* MINIMUM: provisioned again from the anchor the boot image holds, with the floor one below the minimum */
        (void)pp_pep_open(&D->Pep, &D->Config, &s_Saved, Now);
        D->Pep.n_out = 0;
        if (Provision(D, Cfg, 0, Now) != 0)
        {
            D->Starting = 0;
            return -1;
        }
        D->Pep.d.floor_seq   = Cfg->MinSeq > 1 ? Cfg->MinSeq - 1 : 0;
        D->Pep.d.n_floor_ids = 0;
        (void)Persist(D, &D->Pep.d, PP_PART_FLOOR);
        D->Step.FloorAt = 1;
    }
    else if (!s_Saved.provisioned)
    {
        if (pp_pep_open(&D->Pep, &D->Config, NULL, Now) != 0 || Provision(D, Cfg, 1, Now) != 0)
        {
            D->Starting = 0;
            return -1; /* P1: with no anchor the PEP believes nothing */
        }
    }
    else
    {
        if (pp_pep_open(&D->Pep, &D->Config, &s_Saved, Now) != 0)
        {
            D->Starting = 0;
            return -1; /* X10, K2 */
        }
        Collect(D);
        D->Step.Locked = Record == PP_APP_STORE_LOST;
    }
    if (Record != PP_APP_STORE_READ)
    {
        SeedSets(D); /* RC4: the sets a new run decides under from its start */
    }
    D->Starting = 0;
    pp_assembler_init(&D->Assembler, Admit, D, 0, PP_FRAME_LIMIT, PP_CFS_TABLE_MAX);
    D->Started = 1;
    D->WasHeld = D->Pep.held;
    /* the boot release, as if offered, when no release is active */
    if (!D->Pep.d.has_active && !D->Pep.locked && Cfg->NBoot > 0)
    {
        size_t k2;
        int    table = -1;
        for (k2 = 0; k2 < Cfg->NBoot && k2 < PP_APP_BOOT_MAX; k2++)
        {
            pp_pep_stage(&D->Pep, Cfg->Boot[k2].Sealed, Cfg->Boot[k2].SealedLen, Cfg->Boot[k2].Body,
                         Cfg->Boot[k2].BodyLen, Now);
            Collect(D);
            if (Cfg->Boot[k2].HasImageSig)
            {
                table = (int)k2;
            }
        }
        if (table >= 0)
        {
            CommitNamed(D, NULL, 0, Cfg->Boot[table].ImageSig);
        }
    }
    End(D);
    return 0;
}

/* ----------------------------------------------------------------- an operator's answer */
static const pp_statement *SetTable(const PP_AppDist_t *D, int Set, PP_PolicyTable_t *Table);
static PP_PolicyTable_t    s_SetTable, s_WouldTable;
static PP_RunState_t       s_Work; /* a working copy of the run, so a decision's lines are written whole or not at all */

/* OP3: whether an answer `allow` can be carried out as its request was asked: its escalation kept a command this app
 * reads, on the message id proposals are taken on, with a size from a command header to the command struct. Decided
 * before the answer's operator case is written, so the case says whether it was carried out. */
static int Sendable(const PP_AppDist_t *D, const pp_answer *A, PP_AppCommand_t *Command)
{
    if (A->command_len != PP_APP_COMMAND_BYTES || A->command[0] != PP_APP_COMMAND_FORMAT)
    {
        return PP_APP_NOT_SENT_NONE; /* as an older build kept it: its function code is never guessed */
    }
    Command->MsgId   = (uint32_t)A->command[1] | (uint32_t)A->command[2] << 8 | (uint32_t)A->command[3] << 16 |
                     (uint32_t)A->command[4] << 24;
    Command->FcnCode = A->command[5];
    Command->Size    = (uint16_t)(A->command[6] | A->command[7] << 8);
    if (Command->MsgId != D->CommandMid || Command->Size < D->CommandMin || Command->Size > D->CommandMax ||
        D->CommandMax == 0u)
    {
        return PP_APP_NOT_SENT_OTHER;
    }
    return 0;
}

/* OP3, RC4: the answer the core just applied, in install.jsonl, and its one request in a case of basis operator under
 * the floor's image, naming the answer and the floor's statement, with the answer's receipt: a route to allow, or the
 * escalation's own refusal. An answer `allow` whose command cannot be sent as it was asked still closes its
 * escalation, and its case is written `enacted` false. The core applies an answer only under the floor the escalation
 * was made under, so the floor it holds now is that floor. */
static void Answer(PP_AppDist_t *D)
{
    const pp_answer    *a = &D->Pep.answer;
    const pp_statement *floor;
    uint8_t             id[32];
    PP_AppCommand_t     command;
    int                 not_sent = 0;

    D->Step.Answered    = 1;
    D->Step.AnswerAllow = a->allow;
    memcpy(D->Step.AnswerId, a->envelope_id, 32);
    memcpy(D->Step.AnswerReceipt, a->receipt, 32);
    if (LogStatement(D, D->Assembler.t.sealed, D->Assembler.t.sealed_len, D->Assembler.t.body,
                     D->Assembler.t.body_len, id) != 0)
    {
        D->Step.RunError          = 1;
        D->Step.AnswerRecordError = 1;
        return;
    }
    floor = SetTable(D, PP_SET_FLOOR, &s_SetTable);
    if (D->Io == NULL || floor == NULL || memcmp(floor->envelope.policy_sha256, a->policy_sha256, 32) != 0 ||
        a->request_len > PP_REQUEST_MAX)
    {
        D->Step.AnswerRecordError = 1;
        (void)PP_AppDist_SaveRun(D);
        return;
    }
    memset(&command, 0, sizeof(command));
    if (a->allow)
    {
        not_sent = Sendable(D, a, &command);
    }
    s_Work = D->Record.Run;
    if (PP_Run_RecordOperator(&s_Work, D->Io, &D->Keys, floor->envelope.envelope_id, a->envelope_id, &s_SetTable,
                              floor->envelope.body_sha256, a->request, a->request_len, a->allow, a->cause,
                              not_sent == 0, D->Pep.held, &D->Step.AnswerIndex) != 0)
    {
        (void)PP_Run_Recover(&D->Record.Run, D->Io);
        D->Step.AnswerRecordError = 1;
        (void)PP_AppDist_SaveRun(D);
        return;
    }
    D->Record.Run            = s_Work;
    D->Step.AnswerReceipted  = 1;
    D->Step.AnswerRequestLen = a->request_len;
    memcpy(D->Step.AnswerRequest, a->request, a->request_len);
    if (a->allow && not_sent == 0)
    {
        D->Step.AnswerCommand = command; /* OP3: carried out only as the command it was asked as */
        D->Step.AnswerEnact   = 1;
    }
    else if (a->allow)
    {
        D->Step.AnswerNotEnacted = not_sent;
    }
    (void)PP_AppDist_SaveRun(D);
}

/* ----------------------------------------------------------------- the steps */
void PP_AppDist_Frame(PP_AppDist_t *D, const uint8_t *Frame, size_t Len, uint32_t NowMs, long long Now)
{
    uint8_t cause = 0;
    int     event;

    Begin(D, Now);
    if (!D->Started)
    {
        return;
    }
    if (Len >= 1 && (Frame[0] == PP_FRAME_COMMIT || Frame[0] == PP_FRAME_ABORT))
    {
        PP_AppDist_Control(D, Frame, Len, k_Zero64, NowMs, Now); /* a commit with no attestation is refused */
        return;
    }
    event = pp_assembler_receive(&D->Assembler, Frame, Len, NowMs, &cause);
    if (event == PP_ASM_WHOLE)
    {
        pp_pep_stage(&D->Pep, D->Assembler.t.sealed, D->Assembler.t.sealed_len, D->Assembler.t.body,
                     D->Assembler.t.body_len, Now);
        Collect(D);
        if (D->Pep.answer.applied)
        {
            Answer(D); /* OP3: the escalation is answered durably, then receipted before it is carried out */
        }
    }
    else if (event == PP_ASM_DROPPED)
    {
        D->Step.Dropped = cause;
        if (cause != PP_CAUSE_FRAME_INVALID)
        {
            /* G1: an envelope the verifier refused before its body was read (B9) is reported as a refused stage is */
            pp_pep_refuse(&D->Pep, cause, Now);
            Collect(D);
        }
    }
    else if (event == PP_ASM_CONTROL && Frame[0] == PP_FRAME_EPOCH &&
             (Len == 4 + PP_STATEMENT_SIZE || Len == 4 + PP_FRESH_STATEMENT_SIZE))
    {
        /* H9, H16: the epoch and freshness come only from a statement the controller key signed. A bare id,
           a forged statement or one for another stream changes nothing and sends no record. */
        (void)pp_pep_take_statement(&D->Pep, Frame + 4, Len - 4, Now);
    }
    End(D);
}

void PP_AppDist_Control(PP_AppDist_t *D, const uint8_t *Frame, size_t Len, const uint8_t ImageSig[64], uint32_t NowMs,
                        long long Now)
{
    static const uint8_t zero[32];
    uint8_t              cause = 0;
    const pp_durable    *d     = &D->Pep.d;

    Begin(D, Now);
    if (!D->Started)
    {
        return;
    }
    if (pp_assembler_receive(&D->Assembler, Frame, Len, NowMs, &cause) != PP_ASM_CONTROL ||
        (Frame[0] != PP_FRAME_COMMIT && Frame[0] != PP_FRAME_ABORT))
    {
        D->Step.Dropped = cause ? cause : PP_CAUSE_FRAME_INVALID;
        End(D);
        return;
    }
    if (Frame[0] == PP_FRAME_ABORT)
    {
        if (d->has_staged && pp_frame_names(Frame, Len, d->staged.stream, d->staged.seq, d->staged.policy_sha256))
        {
            char      stream[PP_STREAM_MAX + 1];
            long long seq = d->staged.seq;
            uint8_t   policy[32];
            memcpy(stream, d->staged.stream, sizeof(stream));
            memcpy(policy, d->staged.policy_sha256, 32);
            pp_pep_abort(&D->Pep, stream, seq, policy, Now);
        }
        else
        {
            pp_pep_abort(&D->Pep, "", 0, zero, Now); /* A1: an abort that names anything else changes nothing */
        }
        Collect(D);
    }
    else if (pp_frame_delay(Frame, Len) != 0)
    {
        D->Due   = 1; /* B8: at the app's own time plus the delay, so a group flips together */
        D->DueMs = NowMs + pp_frame_delay(Frame, Len);
        memcpy(D->DueFrame, Frame, 46);
        memcpy(D->DueSig, ImageSig, 64);
    }
    else
    {
        CommitNamed(D, Frame, Len, ImageSig);
    }
    End(D);
}

void PP_AppDist_Tick(PP_AppDist_t *D, uint32_t NowMs, long long Now)
{
    Begin(D, Now);
    if (!D->Started)
    {
        return;
    }
    pp_pep_tick(&D->Pep, NowMs, Now);
    Collect(D);
    if (D->Due && (int32_t)(NowMs - D->DueMs) >= 0)
    {
        D->Due = 0;
        CommitNamed(D, D->DueFrame, sizeof(D->DueFrame), D->DueSig);
    }
    End(D);
}

void PP_AppDist_Rollback(PP_AppDist_t *D, long long Now)
{
    const pp_durable *d = &D->Pep.d;
    uint8_t           kept[32];
    uint8_t           cause;

    Begin(D, Now);
    if (!D->Started)
    {
        return;
    }
    pp_pep_tick(&D->Pep, 0, Now);
    Collect(D);
    cause = pp_pep_rollback_check(&D->Pep, Now);
    if (cause != 0)
    {
        (void)pp_pep_rollback(&D->Pep, Now); /* its refusal, or nothing when no release is kept */
        Collect(D);
        End(D);
        return;
    }
    memcpy(kept, d->previous.release, 32);
    if (Switch(D, &d->previous, D->PreviousSig, 1) != 0)
    {
        End(D);
        return;
    }
    D->Switching = 2;
    memcpy(D->NextActiveSig, D->PreviousSig, 64);
    memset(D->NextPreviousSig, 0, 64);
    (void)pp_pep_rollback(&D->Pep, Now);
    Collect(D);
    if (d->has_active && memcmp(d->active.release, kept, 32) == 0)
    {
        memcpy(D->ActiveSig, D->NextActiveSig, 64);
        memset(D->PreviousSig, 0, 64);
    }
    D->Switching = 0;
    End(D);
}

void PP_AppDist_Beat(PP_AppDist_t *D, long long Now)
{
    Begin(D, Now);
    if (!D->Started)
    {
        return;
    }
    pp_pep_record(&D->Pep, PP_EV_BEAT, Now);
    Collect(D);
    End(D);
}

/* ----------------------------------------------------------------- one proposal */
/* OP3: open the escalation the action floor just made, under the SHA-256 of its escalation document, with the
 * proposal's payload kept for an answer. The document names the floor's table, the cause, the reading, the PEP's
 * count of floor answers and its time, and not the PEP, so two apps may write the same bytes (an answer names its
 * PEP, OP2). It is a line of escalations.jsonl before the escalation is open, so every escalation an answer can name
 * is in the run. */
static void Escalate(PP_AppDist_t *D, const PP_RunIo_t *Io, const pp_decision *Asked, const uint8_t *Payload,
                     size_t PayloadLen, const PP_AppCommand_t *Command, PP_AppDecision_t *Out)
{
    static char    doc[512];
    uint8_t        command[PP_APP_COMMAND_BYTES];
    char           reading[256];
    uint8_t        reading_sha[32];
    const uint8_t *floor = NULL;
    size_t         n;
    size_t         len;

    if (D->Pep.d.sets[PP_SET_FLOOR].has_held && D->Pep.d.sets[PP_SET_FLOOR].held.body_len == PP_CFS_TABLE_MAX)
    {
        floor = D->Pep.d.sets[PP_SET_FLOOR].held.body;
    }
    n = PP_Run_ReadingBytes(Payload, PayloadLen, reading, sizeof(reading));
    if (floor == NULL || n == 0 || PayloadLen > PP_REQUEST_MAX)
    {
        return;
    }
    pp_sha256((const uint8_t *)reading, n, reading_sha);
    len = PP_Run_EscalationBytes((uint32_t)(floor[PP_CFS_OFF_VERSION] | floor[PP_CFS_OFF_VERSION + 1] << 8 |
                                            floor[PP_CFS_OFF_VERSION + 2] << 16 |
                                            (uint32_t)floor[PP_CFS_OFF_VERSION + 3] << 24),
                                 Asked->cause, D->Pep.d.floor_answers, Asked->policy_sha256, reading_sha,
                                 (uint64_t)D->Now, doc, sizeof(doc));
    if (len == 0 || Io == NULL)
    {
        return;
    }
    pp_sha256((const uint8_t *)doc, len, Out->EscalationReceipt);
    s_Work = D->Record.Run;
    if (PP_Run_Escalation(&s_Work, Io, doc, len) != 0)
    {
        return; /* not in the run, so not opened: no answer can name it */
    }
    if (Command != NULL)
    {
        command[0] = PP_APP_COMMAND_FORMAT; /* OP3: the command the request was asked as, which an answer sends */
        command[1] = (uint8_t)Command->MsgId;
        command[2] = (uint8_t)(Command->MsgId >> 8);
        command[3] = (uint8_t)(Command->MsgId >> 16);
        command[4] = (uint8_t)(Command->MsgId >> 24);
        command[5] = Command->FcnCode;
        command[6] = (uint8_t)Command->Size;
        command[7] = (uint8_t)(Command->Size >> 8);
    }
    if (pp_pep_escalated(&D->Pep, Out->EscalationReceipt, Payload, PayloadLen, Command != NULL ? command : NULL,
                         Command != NULL ? sizeof(command) : 0u) != 0)
    {
        (void)PP_Run_Recover(&D->Record.Run, Io); /* the line goes again with the escalation that did not open */
        return;
    }
    D->Record.Run  = s_Work;
    Out->Escalated = 1;
    (void)PP_AppDist_SaveRun(D);
}

static uint8_t KindOf(uint8_t Outcome)
{
    return Outcome == PP_OUT_ALLOW ? PP_KIND_ALLOW : Outcome == PP_OUT_ESCALATE ? PP_KIND_ESCALATE : PP_KIND_REFUSE;
}

/* RC4: the install set's table of `Set`, as the app's table struct in `Table`, and its statement, or NULL */
static const pp_statement *SetTable(const PP_AppDist_t *D, int Set, PP_PolicyTable_t *Table)
{
    const pp_install_set *set = &D->Pep.d.sets[Set];

    if (!set->has_held || set->held.body_len != PP_CFS_TABLE_MAX)
    {
        return NULL;
    }
    memset(Table, 0, sizeof(*Table));
    memcpy(Table, set->held.body, PP_CFS_TABLE_MAX);
    return &set->held;
}

/* the verdict a set's table gave, from the core's decision: the rule of its matching edge, or its no-match refusal.
 * -1 when the rule's action is not the decision's, which leaves nothing to carry out */
static int SetVerdict(const PP_PolicyTable_t *Table, int Rule, uint8_t Outcome, uint8_t Cause, PP_Verdict_t *V)
{
    V->Reason = PP_REASON_NONE;
    V->Field  = -1;
    if (Rule >= 0)
    {
        if (Rule >= (int)Table->RuleCount || Rule >= PRISMPATH_APP_MAX_RULES)
        {
            return -1;
        }
        V->Rule  = (int16_t)Rule;
        V->Kind  = Table->Rules[Rule].Kind;
        V->Cause = Table->Rules[Rule].Cause;
    }
    else
    {
        V->Rule  = -1;
        V->Kind  = PP_KIND_REFUSE;
        V->Cause = Table->NoMatchCause;
    }
    return V->Kind == KindOf(Outcome) && (V->Kind == PP_KIND_ALLOW || (uint8_t)V->Cause == Cause) ? 0 : -1;
}

void PP_AppDist_Propose(PP_AppDist_t *D, const PP_RunIo_t *Io, const uint8_t *Payload, size_t PayloadLen,
                        const PP_AppCommand_t *Command, uint32_t MonitorAge, long long Now, PP_AppDecision_t *Out)
{
    static uint8_t      regs[4 + 8 * PRISMPATH_APP_FIELD_COUNT];
    uint32_t            ages[PRISMPATH_APP_FIELD_COUNT];
    PP_Verdict_t        verdict;
    PP_Verdict_t        would;
    pp_decision         asked;
    const pp_statement *set   = NULL; /* the install statement whose table decided */
    const pp_statement *would_set = NULL; /* the fallback policy's, when its answer is the `would` line */
    int                 kind  = PP_CASE_RELEASE;
    int                 with_would = 0; /* PP_CASE_WOULD or PP_CASE_FALLBACK_WOULD for a `would` line (AF7) */
    int                 escalate   = 0; /* OP3: a floor escalation receipted, opened once its lines are written */
    size_t              n;
    int                 k;
    int                 receipt = 0;

    Begin(D, Now);
    memset(Out, 0, sizeof(*Out));
    memset(&asked, 0, sizeof(asked));
    Out->Kind  = PP_KIND_REFUSE;
    Out->Cause = PP_NO_IMAGE_CAUSE;
    Out->Rule            = -1;
    Out->Field           = -1;
    Out->FloorUnableRule = -1;
    if (!D->Started)
    {
        return;
    }
    for (k = 0; k < PRISMPATH_APP_FIELD_COUNT; k++)
    {
        ages[k] = D->Layout.fields[k].role == PP_ROLE_INDEPENDENT ? MonitorAge : PP_AGE_NONE;
    }
    n = PP_Kernel_Registers(Payload, PayloadLen, regs, sizeof(regs), &verdict);
    if (n == 0)
    {
        /* the boundary: a reading outside its field definitions is refused before any set decides (section 9.4), in
         * the case of the release or of the fallback policy that decides now */
        int     mark  = 0;
        uint8_t cause = pp_pep_decide(&D->Pep, &mark, Now);
        Collect(D);
        Out->Held = mark;
        if (PP_Kernel_Active())
        {
            Out->Basis = PP_BASIS_RELEASE;
            receipt    = 1;
        }
        else if (cause == 0 && (set = SetTable(D, PP_SET_FALLBACK, &s_SetTable)) != NULL)
        {
            Out->Basis = PP_BASIS_FALLBACK; /* FB1: no release decides, and the fallback policy does */
            kind       = PP_CASE_FALLBACK;
            receipt    = 1;
        }
        else
        {
            Out->Basis = PP_BASIS_NONE;
        }
    }
    else
    {
        pp_pep_ask(&D->Pep, regs, n, ages, Now, &asked);
        Collect(D);
        Out->Basis              = asked.basis;
        Out->Held               = asked.held_mark;
        Out->FloorUnable        = asked.floor_unable;
        Out->FloorUnablePurpose = asked.floor_unable_purpose;
        Out->FloorUnableRule    = asked.floor_unable_rule;
        if (asked.basis == PP_BASIS_RELEASE)
        {
            PP_Kernel_Decide(Payload, PayloadLen, &verdict);
            if (verdict.Kind != KindOf(asked.outcome) || (verdict.Kind != PP_KIND_ALLOW && verdict.Cause != asked.cause))
            {
                Out->RecordError = 1; /* the kernel and the core read the table apart: nothing is carried out */
                End(D);
                return;
            }
            receipt = 1;
        }
        else if (asked.basis == PP_BASIS_FLOOR && asked.rate_escalated)
        {
            /* AF8: past the signed rate the floor escalates with dist:floor-rate, which is no decision of its table, so
             * no line of a core run carries it: refused, unreceipted, and the escalation opened (OP3) */
            verdict.Kind    = PP_KIND_REFUSE;
            verdict.Cause   = asked.cause;
            verdict.Rule    = -1;
            verdict.Field   = -1;
            verdict.Reason  = PP_REASON_NONE;
            Out->NotEnacted = 1;
            Escalate(D, Io, &asked, Payload, PayloadLen, Command, Out);
        }
        else if (asked.basis == PP_BASIS_FLOOR && asked.cause == PP_CAUSE_SAVE_FAILED)
        {
            /* AF8: an override whose count the core could not save is refused by the floor with dist:save-failed,
             * which is no decision of its table, so no line of a core run carries it: refused and unreceipted */
            verdict.Kind   = PP_KIND_REFUSE;
            verdict.Cause  = asked.cause;
            verdict.Rule   = -1;
            verdict.Field  = -1;
            verdict.Reason = PP_REASON_NONE;
        }
        else if (asked.basis == PP_BASIS_FLOOR || asked.basis == PP_BASIS_FALLBACK)
        {
            /* RC4: decided by the install set's table, enacted, and receipted in a case of its basis */
            kind = asked.basis == PP_BASIS_FLOOR ? PP_CASE_FLOOR : PP_CASE_FALLBACK;
            set  = SetTable(D, asked.basis == PP_BASIS_FLOOR ? PP_SET_FLOOR : PP_SET_FALLBACK, &s_SetTable);
            if (set == NULL || SetVerdict(&s_SetTable, asked.decided_rule, asked.outcome, asked.cause, &verdict) != 0)
            {
                Out->RecordError = 1;
                End(D);
                return;
            }
            if (kind == PP_CASE_FLOOR && asked.would == PP_OUT_NONE)
            {
                kind = PP_CASE_FLOOR_ALONE; /* AF7: no release and no fallback policy to ask, so `asked` is false */
            }
            else if (kind == PP_CASE_FLOOR && !PP_Kernel_Active())
            {
                /* AF7, FB1: the fallback policy decides, so its answer for the same reading is a not enacted line of
                 * its own case, decided by its table as the core read it */
                would_set = SetTable(D, PP_SET_FALLBACK, &s_WouldTable);
                if (would_set == NULL || !asked.has_would_policy ||
                    memcmp(asked.would_policy, would_set->envelope.policy_sha256, 32) != 0 ||
                    SetVerdict(&s_WouldTable, asked.would_rule, asked.would, asked.would_cause, &would) != 0)
                {
                    Out->RecordError = 1;
                    End(D);
                    return;
                }
                with_would = PP_CASE_FALLBACK_WOULD;
            }
            else if (kind == PP_CASE_FLOOR)
            {
                /* AF7: the release decides, so its answer for the same reading is a not enacted line */
                PP_Kernel_Decide(Payload, PayloadLen, &would);
                if (would.Kind != KindOf(asked.would) ||
                    (would.Kind != PP_KIND_ALLOW && (uint8_t)would.Cause != asked.would_cause))
                {
                    Out->RecordError = 1;
                    End(D);
                    return;
                }
                with_would = PP_CASE_WOULD;
            }
            escalate = asked.basis == PP_BASIS_FLOOR && asked.outcome == PP_OUT_ESCALATE;
            receipt  = 1;
        }
        else
        {
            verdict.Kind   = PP_KIND_REFUSE;
            verdict.Cause  = asked.cause;
            verdict.Rule   = -1;
            verdict.Field  = -1;
            verdict.Reason = PP_REASON_NONE;
        }
    }
    Out->Kind  = verdict.Kind;
    Out->Cause = verdict.Cause;
    Out->Rule  = verdict.Rule;
    Out->Field = verdict.Field;
    if (receipt)
    {
        uint8_t  leaf[32];
        uint64_t index;
        int      rc;

        s_Work = D->Record.Run;
        if (kind == PP_CASE_RELEASE)
        {
            rc = PP_Run_RecordCase(&s_Work, Io, &D->Keys, kind, NULL, &D->Active, D->ActiveDigest, Payload, PayloadLen,
                                   &verdict, Out->Held, &Out->Receipt, leaf);
        }
        else
        {
            rc = PP_Run_RecordCase(&s_Work, Io, &D->Keys, kind, set->envelope.envelope_id, &s_SetTable,
                                   set->envelope.body_sha256, Payload, PayloadLen, &verdict, Out->Held, &Out->Receipt,
                                   leaf);
        }
        if (rc == 0 && asked.counted)
        {
            rc = PP_Run_Rate(&s_Work, Io, (uint32_t)asked.rule, (uint64_t)asked.window, asked.count, leaf); /* AF8 */
        }
        if (rc == 0 && with_would == PP_CASE_WOULD)
        {
            rc = PP_Run_RecordCase(&s_Work, Io, &D->Keys, PP_CASE_WOULD, NULL, &D->Active, D->ActiveDigest, Payload,
                                   PayloadLen, &would, Out->Held, &index, leaf);
        }
        else if (rc == 0 && with_would == PP_CASE_FALLBACK_WOULD)
        {
            rc = PP_Run_RecordCase(&s_Work, Io, &D->Keys, PP_CASE_FALLBACK_WOULD, would_set->envelope.envelope_id,
                                   &s_WouldTable, would_set->envelope.body_sha256, Payload, PayloadLen, &would,
                                   Out->Held, &index, leaf);
        }
        if (rc == 0)
        {
            D->Record.Run  = s_Work;
            Out->Receipted = 1;
            (void)PP_AppDist_SaveRun(D);
            if (escalate)
            {
                Escalate(D, Io, &asked, Payload, PayloadLen, Command, Out); /* OP3: answerable once it is receipted */
            }
        }
        else
        {
            (void)PP_Run_Recover(&D->Record.Run, Io); /* cut back every line of this decision */
            Out->RecordError = 1;
        }
    }
    End(D);
}

/* ----------------------------------------------------------------- the ground's statement files */
static uint32_t U32(const uint8_t *P)
{
    return (uint32_t)P[0] | (uint32_t)P[1] << 8 | (uint32_t)P[2] << 16 | (uint32_t)P[3] << 24;
}

int PP_AppDist_ReadStatement(const uint8_t *Data, size_t Len, PP_AppStatement_t *Out)
{
    size_t at = 4;
    size_t n;

    memset(Out, 0, sizeof(*Out));
    if (Len < 13 || memcmp(Data, "PPST", 4) != 0)
    {
        return -1;
    }
    n = U32(Data + at);
    at += 4;
    if (n < 1 || n > PP_MAX_SEALED || at + n + 5 > Len)
    {
        return -1;
    }
    Out->Sealed    = Data + at;
    Out->SealedLen = n;
    at += n;
    n = U32(Data + at);
    at += 4;
    if (n > PP_INSTALL_BODY_MAX || at + n + 1 > Len)
    {
        return -1;
    }
    Out->Body    = Data + at;
    Out->BodyLen = n;
    at += n;
    Out->HasImageSig = Data[at++];
    if (Out->HasImageSig > 1 || at + (Out->HasImageSig ? 64u : 0u) != Len)
    {
        return -1;
    }
    if (Out->HasImageSig)
    {
        memcpy(Out->ImageSig, Data + at, 64);
    }
    return 0;
}
