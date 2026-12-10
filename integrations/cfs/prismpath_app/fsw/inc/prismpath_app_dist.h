/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Crystal Warden Supply Chain Labs LLC */

/**
 * @file
 *   The cFS app as an enforcement point of policy distribution (docs/design/spec-policy-distribution.md, the `cfs`
 *   kind), with no cFE in it: the C core of distribution (prismpath-hw/dist), its durable state in the app's stores,
 *   the table service as the runtime switch, and the decisions and receipts of each proposal.
 *
 * A table is admitted by its distribution envelope. The ground sends the sealed envelope and the table's bytes before
 * ImageSig in the frames of section 8.3 on the app's command topic (an offer, then chunks), and a commit or an abort
 * frame after them, the commit with the table's ImageSig, the core run's image attestation, beside it. The core
 * verifies and stages what the frames assemble (V1, G1). A commit goes through the table service before the core
 * flips: the app asks the core what the commit would answer (pp_pep_commit_check), loads the whole table with
 * CFE_TBL_Load from its address, whose validation callback holds it to the same answer and to the kernel's checks,
 * and commits only once the table service has taken it. At one `now` the core answers the commit as it answered the
 * check, since nothing runs in between, so a failed load leaves the core where it was and its active record is never
 * ahead of the table service (section 9.5). What decides is the kernel, which the core's runtime step activates from
 * the active release it holds, so a table the table service holds by another path never decides.
 *
 * What the core keeps durably is in parts (pp_durable). The anchor, the counter, the trust store with its time floor,
 * the floor of section 6 (its seq and envelope ids) and a commit's intent are in the Critical Data Store record with
 * the run, so a processor reset keeps them and a store that does not read loses them together: that is the lost floor
 * of Q5, answered as the mission chooses (LOCK by default, or MINIMUM). The releases are files, each with the image
 * attestation of its table. The install record, its rate counts and the three install sets are files, and their
 * second copies are a Critical Data Store area apart from the file (IS10).
 *
 * Every bound is a constant here or in pp_dist.h, and nothing is allocated.
 */
#ifndef PRISMPATH_APP_DIST_H
#define PRISMPATH_APP_DIST_H

#include <stddef.h>
#include <stdint.h>

#include "pp_dist.h"
#include "prismpath_app_kernel.h"
#include "prismpath_app_run.h"

#if PP_TABLE_MAX < PP_CFS_TABLE_MAX
#error "the cFS app builds the C core of distribution with -DPP_TABLE_MAX=4692, the bound of a cfs.table (CMakeLists.txt)"
#endif

/** The expiry response (X6), a platform setting the PEP is provisioned with and held to (X10). */
#define PP_EXPIRY_REFUSE 0 /**< the release lapses at expiry and every decision is refused */
#define PP_EXPIRY_HOLD   1 /**< the expired release keeps deciding, every record and receipt marked held */

/** What a store held at a start. */
enum
{
    PP_APP_STORE_ABSENT = 0, /**< none: a power on reset, or a store that was deleted */
    PP_APP_STORE_READ   = 1,
    PP_APP_STORE_LOST   = 2  /**< present and not readable */
};

/** The parts of the core kept in the Critical Data Store record, and the bytes each may take packed. The anchor part
 *  is not one of them: it holds the marks of IS9 and IS10 and is kept in two copies with the install parts. */
enum
{
    PP_APP_SMALL_COUNTER,
    PP_APP_SMALL_TRUST,
    PP_APP_SMALL_FLOOR,
    PP_APP_SMALL_PENDING,
    PP_APP_SMALL_PARTS
};
#define PP_APP_SMALL_BYTES 8960 /* the four packed, the trust store's 8,372 the largest (K5, R7) */

/** The parts kept in two copies (IS10), and the bytes each may take packed. */
enum
{
    PP_APP_COPY_INSTALL,
    PP_APP_COPY_RATES,
    PP_APP_COPY_FLOOR,
    PP_APP_COPY_FALLBACK,
    PP_APP_COPY_CEILING,
    PP_APP_COPY_ANCHOR, /**< P2, X10, IS9, IS10: provisioned, the stream, the expiry response and the marks */
    PP_APP_COPY_PARTS
};
#define PP_APP_SET_BYTES  (12 + 2 * (8 + PP_MAX_SEALED + PP_INSTALL_BODY_MAX)) /* a set, held and staged */
#define PP_APP_RATES_BYTES 1536 /* the rate counts of AF8 and OP4 and the eight open escalations of OP3 */
#define PP_APP_ANCHOR_BYTES 512 /* with the witness of SI2 */
#define PP_APP_COPY_BYTES (1024 + PP_APP_RATES_BYTES + 3 * PP_APP_SET_BYTES + PP_APP_ANCHOR_BYTES)

/** The record: the run, and the core's parts the store Q5 can lose. Plain data. It is kept in two copies, in the
 *  Critical Data Store and in the file PP_APP_RECORD_FILE, so a power on reset, which clears the Critical Data Store,
 *  finds it in the file; it is lost only when no copy of it reads. */
typedef struct
{
    uint32_t      Magic; /**< PP_APP_RECORD_MAGIC */
    uint32_t      Size;  /**< sizeof(PP_AppRecord_t) */
    PP_RunState_t Run;
    uint32_t      Len[PP_APP_SMALL_PARTS]; /**< 0 for a part never written */
    uint8_t       Bytes[PP_APP_SMALL_BYTES];
} PP_AppRecord_t;
#define PP_APP_RECORD_MAGIC 0x50504452u /* "PPDR" */
#define PP_APP_RECORD_FILE  "record.ppd"   /**< the record's second copy, under the app's distribution directory */

/** The Critical Data Store area that holds the second copy of the install parts (IS10). Plain data. */
typedef struct
{
    uint32_t Magic; /**< PP_APP_COPY_MAGIC */
    uint32_t Size;
    uint32_t Len[PP_APP_COPY_PARTS];
    uint8_t  Bytes[PP_APP_COPY_BYTES];
} PP_AppInstallCopy_t;
#define PP_APP_COPY_MAGIC 0x50504943u /* "PPIC" */

/** The app's stores and its table service. */
typedef struct
{
    void *Ctx;
    int (*SaveRecord)(void *Ctx);  /**< copy the record to the Critical Data Store, 0 when it did */
    int (*SaveCopy)(void *Ctx);    /**< copy the install copy to its area */
    int (*WriteFile)(void *Ctx, const char *Name, const void *Data, size_t Len); /**< replace a file whole */
    int32_t (*ReadFile)(void *Ctx, const char *Name, void *Data, size_t Cap);   /**< its bytes, or -1 for none */
    int (*LoadTable)(void *Ctx, const PP_PolicyTable_t *Table); /**< through the table service: 0 when it took it */
} PP_AppStore_t;

/** A sealed envelope and its body as the ground's provisioning writes them on the file system, with the table's image
 *  attestation for a release's table (integrations/cfs/ground/provision.py, `statement_file`). */
typedef struct
{
    const uint8_t *Sealed;
    size_t         SealedLen;
    const uint8_t *Body;
    size_t         BodyLen;
    int            HasImageSig;
    uint8_t        ImageSig[64];
} PP_AppStatement_t;

#define PP_APP_BROUGHT_MAX 4 /**< install statements brought with the anchor (P2 step 3) */
#define PP_APP_BOOT_MAX    2 /**< a boot release: its widening statement and its table */

/** What the app was built and provisioned with. */
typedef struct
{
    int            ExpiryResponse; /**< PP_EXPIRY_REFUSE or PP_EXPIRY_HOLD */
    int            LostFloor;      /**< PP_LOST_FLOOR_LOCK or PP_LOST_FLOOR_MINIMUM */
    long long      MinSeq;         /**< the lowest seq a MINIMUM floor admits */
    uint32_t       MonitorStale;   /**< PRISMPATH_APP_MONITOR_STALE_SECS */
    uint8_t        InstanceSeed[32];
    const uint8_t *Anchor;         /**< the trust anchor document, or NULL for none */
    size_t         AnchorLen;
    PP_AppStatement_t Brought[PP_APP_BROUGHT_MAX];
    size_t            NBrought;
    PP_AppStatement_t Boot[PP_APP_BOOT_MAX];
    size_t            NBoot;
    uint32_t       CommandMid;     /**< OP3: the message id proposals are taken on, the one a kept command must carry
                                        for an answer `allow` to send it */
    uint16_t       CommandMin;     /**< the size of a command header, the least a kept command's size may be */
    uint16_t       CommandMax;     /**< the size of the command struct an answer sends, the most it may be */
} PP_AppDistConfig_t;

/** OP3: how a proposal was asked beside its payload, kept with its escalation in the core's record (pp_escalation
 *  command), so an answer `allow` sends the command that was asked and no other: its message id, its function code
 *  and its size, the header's. The checksum is not kept, since the app generates it again for the vehicle message id
 *  as it does for an allowed proposal. */
typedef struct
{
    uint32_t MsgId;   /**< the proposal's message id, as CFE_SB_MsgIdToValue gives it */
    uint8_t  FcnCode; /**< its function code */
    uint16_t Size;    /**< the size its header gave */
} PP_AppCommand_t;
#define PP_APP_NOT_SENT_NONE  1 /**< AnswerNotEnacted: the escalation kept no command this app reads */
#define PP_APP_NOT_SENT_OTHER 2 /**< AnswerNotEnacted: the kept command is not one the app can send as it was asked */
#define PP_APP_COMMAND_FORMAT 1 /**< the first byte of a kept command: a format byte, then the id, code and size */
#define PP_APP_COMMAND_BYTES  8 /**< format 1, message id 4, function code 1, size 2, little endian */
_Static_assert(PP_APP_COMMAND_BYTES <= PP_COMMAND_MAX, "a kept command fits the core's escalation");

/** One step's outcome, for the app's events. */
#define PP_APP_OUTBOX 16
typedef struct
{
    size_t  N;
    size_t  Len[PP_APP_OUTBOX];
    uint8_t Record[PP_APP_OUTBOX][PP_RECORD_MAX]; /**< every state record the step made, oldest first */
    int     HoldBegan, HoldEnded;  /**< X7: the hold began or ended in this step */
    int     Provisioned;           /**< P2: the app provisioned itself from its anchor in this step */
    uint8_t Fingerprint[32];       /**< the anchor's, when provisioned */
    int     Locked;                /**< the floor was lost and the mission's response is LOCK */
    int     FloorAt;               /**< the floor was lost and the response is MINIMUM: admitted from MinSeq */
    uint8_t TableCause;            /**< the table service refused a switch with this cause (0 for none) */
    int     TableBusy;             /**< the table service refused a switch for its own reason */
    uint8_t Dropped;               /**< a transfer the frames dropped, with this cause */
    int     Answered;              /**< OP3: an operator's answer was applied in this step, durably first */
    int     AnswerAllow;           /**< the answer was `allow` */
    uint8_t AnswerId[32];          /**< its envelope id */
    uint8_t AnswerReceipt[32];     /**< the receipt hash of the escalation it answered */
    int     AnswerReceipted;       /**< its operator case was written (OP3, RC4), receipt AnswerIndex: an answer
                                        `allow` is then carried out with AnswerRequest */
    int     AnswerRecordError;     /**< the operator case could not be written, so an answer `allow` is not carried
                                        out */
    uint64_t AnswerIndex;
    size_t  AnswerRequestLen;      /**< the escalated request, the payload the escalation kept */
    uint8_t AnswerRequest[PP_REQUEST_MAX];
    int     AnswerEnact;           /**< an answer `allow` whose case is written and whose escalation kept the command
                                        it was asked as, AnswerCommand: the app sends that command with AnswerRequest */
    int     AnswerNotEnacted;      /**< an answer `allow` whose operator case is written `enacted` false, since the
                                        command cannot be sent as it was asked: PP_APP_NOT_SENT_NONE when its
                                        escalation kept no command this app reads, as one kept by an older build, since
                                        no function code is guessed, and PP_APP_NOT_SENT_OTHER when the kept command
                                        has another message id than CommandMid or a size outside the command struct */
    PP_AppCommand_t AnswerCommand;
    int     RunError;              /**< the run's files could not be begun, or an install statement the core applied
                                        could not be written to install.jsonl, so the run will not verify (RC4) */
    int              HasCeilingEvent; /**< ceiling refusal or lapse recorded in this step */
    pp_ceiling_event LastCeilingEvent;
} PP_AppStep_t;

/** One decision of a proposal. */
typedef struct
{
    uint8_t  Kind;      /**< PP_KIND_*: what the app acts on */
    uint16_t Cause;     /**< the registered cause of a refusal or an escalation */
    int16_t  Rule;      /**< the rule that decided, or -1 */
    int16_t  Field;     /**< the field the boundary refused, or -1 */
    uint8_t  Basis;     /**< PP_BASIS_* of the decision (RC1) */
    int      Held;      /**< decided while held (X7) */
    int      Receipted; /**< a receipt was written, at Receipt */
    uint64_t Receipt;
    int      NotEnacted;   /**< the action floor escalated past its signed rate (dist:floor-rate, AF8), which no
                                line of a core run carries, since its table allows the request: refused, unreceipted,
                                its escalation opened, and an operator's answer to it receipted (OP3) */
    int      RecordError;  /**< the decision could not be receipted, so an allow is not carried out */
    int      Escalated;    /**< OP3: an escalation of the action floor is open, under EscalationReceipt */
    uint8_t  EscalationReceipt[32]; /**< the SHA-256 of the escalation's document (PP_Run_EscalationBytes) */
    uint8_t  FloorUnable;        /**< PP_FLOOR_UNABLE_* when a matched action floor rule could not answer */
    uint8_t  FloorUnablePurpose; /**< PP_PURPOSE_* of the unable floor rule */
    int      FloorUnableRule;    /**< matched floor rule index when FloorUnable is nonzero, else -1 */
} PP_AppDecision_t;

/** The app's enforcement point. One per app, in static storage. */
#define PP_APP_SEEN_MAX 8 /**< install statements a start applies, which it does not write to a new run twice */

typedef struct
{
    PP_AppStore_t       Store;
    const PP_RunIo_t   *Io;     /**< the run's files, set before the start: install.jsonl is written as the core
                                     applies each install statement (RC4) */
    PP_AppRecord_t      Record; /**< the Critical Data Store record, kept as the store holds it */
    PP_AppInstallCopy_t Copy;
    PP_RunKeys_t        Keys;
    pp_pep_machine      Pep;
    pp_config           Config;
    pp_layout           Layout;
    pp_assembler        Assembler;
    int                 Started;  /**< 0 when the core refused to start (X10, K2): nothing is admitted or decided */
    int                 RecordRead; /**< the record read at the last start, from the Critical Data Store or its file:
                                         the caller recovers the run from it, else begins a new run */
    PP_PolicyTable_t    Active;   /**< the table the kernel decides with, its digest and image attestation */
    uint8_t             ActiveDigest[32];
    uint8_t             ActiveSig[64], PreviousSig[64]; /**< the image attestations of the active and kept tables */
    int                 Switching;  /**< 1 for a commit, 2 for a rollback, while the core flips */
    uint8_t             NextActiveSig[64], NextPreviousSig[64];
    int                 Pending;    /**< 1: a switch is in the table service, which its validation admits; 2: the
                                         active table shown again */
    PP_PolicyTable_t    PendingTable;
    int                 PendingRollback;
    char                PendingStream[PP_STREAM_MAX + 1];
    long long           PendingSeq;
    uint8_t             PendingPolicy[32];
    long long           Now;
    int                 Due;        /**< B8: a commit waiting for its delay */
    uint32_t            DueMs;
    uint8_t             DueFrame[46];
    uint8_t             DueSig[64];
    int                 WasHeld;
    int                 Starting;   /**< within PP_AppDist_Start */
    size_t              NSeen;
    uint8_t             Seen[PP_APP_SEEN_MAX][32]; /**< the envelope ids applied by this start */
    uint32_t            CommandMid;     /**< OP3: the start's PP_AppDistConfig_t CommandMid, CommandMin, CommandMax */
    uint16_t            CommandMin, CommandMax;
    PP_AppStep_t        Step;
} PP_AppDist_t;

/**
 * Start the enforcement point. Record and Copy are what the two Critical Data Store areas held, with what each was
 * (PP_APP_STORE_*), already copied into D->Record and D->Copy by the caller. A Critical Data Store record that does
 * not read is taken from its file, PP_APP_RECORD_FILE, as a power on reset needs, and D->RecordRead says whether a
 * copy read. A record that is absent from both beside no part of the core on file or in the copy area is a first
 * start: a new run begins (its files begun through D->Io) and the app provisions itself from its anchor and the
 * statements brought with it (P2, P4). A new run's install.jsonl starts with every install set the core holds, and
 * each install statement the core applies after is appended to it (RC4), so a run is verified with the install key
 * set the app held when it began pinned. A record no copy of which reads beside the app's other files is a record
 * that is lost, and an anchor part neither copy holds beside another part locks the core (P1, IS9, IS10). A record
 * that is lost loses the floor: under PP_LOST_FLOOR_LOCK the core is locked until ground deletes the store and
 * restarts the app, and under PP_LOST_FLOOR_MINIMUM the app provisions itself again from its anchor with the floor
 * one below MinSeq. A record that reads restores the run and the core. When no release is active the boot release
 * is staged and committed as if offered. Returns 0, or -1 when the core refused to start.
 */
int PP_AppDist_Start(PP_AppDist_t *D, const PP_AppDistConfig_t *Cfg, int Record, int Copy, uint32_t NowMs,
                     long long Now);

/** One frame of an offer or a chunk from the command topic, at the app's monotonic time and its time. An operator's
 *  answer travels in these frames as any sealed envelope does (OP2): the core applies it, durably first, and the app
 *  enacts it (OP3, RC4). The answer is appended to install.jsonl and its one request is receipted in a case of basis
 *  operator under the floor's image, naming the answer and the floor's statement, its receipt a route to allow or the
 *  escalation's own refusal. Step says so, with the request an answer `allow` lets through, which the app carries
 *  out only once the case is written. */
void PP_AppDist_Frame(PP_AppDist_t *D, const uint8_t *Frame, size_t Len, uint32_t NowMs, long long Now);

/** A commit or an abort frame, the commit with the table's image attestation. */
void PP_AppDist_Control(PP_AppDist_t *D, const uint8_t *Frame, size_t Len, const uint8_t ImageSig[64], uint32_t NowMs,
                        long long Now);

/** X1, B8: the expiry check, and a commit whose delay has passed. */
void PP_AppDist_Tick(PP_AppDist_t *D, uint32_t NowMs, long long Now);

/** RB1: the local rollback, through the table service as a commit is. */
void PP_AppDist_Rollback(PP_AppDist_t *D, long long Now);

/** A state record of the PEP as it is now (a beat for housekeeping). */
void PP_AppDist_Beat(PP_AppDist_t *D, long long Now);

/** The table service's validation of a table being loaded: 0 when it is the switch the app is making, the kernel
 *  passes it and the core still answers the switch as it did, else the cause. A table loaded by any other path, such
 *  as a ground table load from a file, has no envelope and is refused with dist:not-staged. */
int PP_AppDist_ValidateTable(PP_AppDist_t *D, const PP_PolicyTable_t *Table);

/**
 * Decide one proposal: the boundary first, then the core asks the action floor and the active release or the
 * fallback policy (AF1, FB1), and the kernel decides a release decision, which is receipted (with the hold mark of
 * X7 in its case) before it is acted on. MonitorAge is the age in seconds of the monitor's last verdict, or
 * PP_AGE_NONE. A decision of the action floor or of the fallback policy is enacted as the set's table decides, and
 * receipted first in a case of its basis keyed by that table and naming its install statement (RC4). When the action
 * floor answers and the release decides, the release's answer for the same reading is a second line, in a case of the
 * release marked not enacted (AF7), and a counted override writes its line of rates.jsonl (AF8). An escalation by
 * the action floor is opened in the core (OP3), under the SHA-256 of its escalation document, which is a line of
 * escalations.jsonl and which the app downlinks so the ground can seal an operator's answer to it; the request is kept
 * with it. When the fallback policy decides and the floor answers, the fallback policy's answer is a not enacted line
 * in a case of the fallback policy, and a floor decision with no release and no fallback policy to ask is in a floor
 * case marked `asked` false. An escalation past the floor's rate (dist:floor-rate) has no line in a core run, since
 * the floor's table allows the request: it is refused unreceipted and counted NotEnacted, and its escalation is opened
 * and answered as any other. `Command` is how the proposal was asked, kept with an escalation so an answer `allow`
 * carries out that command; NULL keeps none, and such an escalation is never carried out.
 */
void PP_AppDist_Propose(PP_AppDist_t *D, const PP_RunIo_t *Io, const uint8_t *Payload, size_t PayloadLen,
                        const PP_AppCommand_t *Command, uint32_t MonitorAge, long long Now, PP_AppDecision_t *Out);

/** Load the table that decides now through the table service, after a start, so it shows what the kernel holds. */
int PP_AppDist_LoadActive(PP_AppDist_t *D);

/** Save the record after the run changed (a receipt, a seal). 0 when the store took it. */
int PP_AppDist_SaveRun(PP_AppDist_t *D);

/** The parts' file names, under the app's distribution directory. */
extern const char *const PP_AppDistFiles[3 + PP_APP_COPY_PARTS];

/** Read a statement file of the ground's provisioning (`statement_file`) in place: 0, or -1 when it is not one. */
int PP_AppDist_ReadStatement(const uint8_t *Data, size_t Len, PP_AppStatement_t *Out);

#endif
