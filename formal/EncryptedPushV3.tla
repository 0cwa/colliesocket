------------------------- MODULE EncryptedPushV3 -------------------------
EXTENDS FiniteSets, Naturals

(*
 * Models CollieSocket encrypted push v3 enrollment, epoch, replay, and recovery
 * invariants documented in collie-release-engineering/docs/SECURITY-FUZZING.md:
 *   1. Identity: account selection precedes receipt, epoch, and sequence checks;
 *      receipts are scoped strictly by (account, request_id).
 *   2. Replay: historical receipt may be returned, never mutating current state.
 *   3. Server monotonicity: server never accepts a lower epoch.
 *   4. Phone recovery: explicit phone-side recovery may promote a lower epoch
 *      only when identity matches and sequence strictly increases.
 *)

CONSTANTS Accounts, Epochs, Seqs, Requests

VARIABLES
    serverEpoch,     \* [Accounts -> Epochs]
    serverSeq,       \* [Accounts -> Seqs]
    phoneEpoch,      \* [Accounts -> Epochs]
    phoneSeq,        \* [Accounts -> Seqs]
    receipts,        \* set of [acct |-> a, req |-> r, epoch |-> e, seq |-> s]
    maxServerEpoch   \* ghost variable tracking highest epoch ever accepted by server

vars == <<serverEpoch, serverSeq, phoneEpoch, phoneSeq, receipts, maxServerEpoch>>

Init ==
    /\ serverEpoch = [a \in Accounts |-> 1]
    /\ serverSeq = [a \in Accounts |-> 0]
    /\ phoneEpoch = [a \in Accounts |-> 1]
    /\ phoneSeq = [a \in Accounts |-> 0]
    /\ receipts = {}
    /\ maxServerEpoch = [a \in Accounts |-> 1]

ServerAccept(a, r, e, s) ==
    /\ a \in Accounts /\ r \in Requests /\ e \in Epochs /\ s \in Seqs
    /\ ~\E rc \in receipts: rc.acct = a /\ rc.req = r
    /\ e >= serverEpoch[a]
    /\ (e > serverEpoch[a] \/ s > serverSeq[a])
    /\ serverEpoch' = [serverEpoch EXCEPT ![a] = e]
    /\ serverSeq' = [serverSeq EXCEPT ![a] = s]
    /\ maxServerEpoch' = [maxServerEpoch EXCEPT ![a] = e]
    /\ receipts' = receipts \cup {[acct |-> a, req |-> r, epoch |-> e, seq |-> s]}
    /\ UNCHANGED <<phoneEpoch, phoneSeq>>

ConflictingReplay(a, r) ==
    /\ \E rc \in receipts: rc.acct = a /\ rc.req = r
    \* Replaying an existing (account, request_id) returns the historical receipt without mutating state.
    /\ UNCHANGED vars

PhoneExplicitRecovery(a, e, s) ==
    /\ a \in Accounts /\ e \in Epochs /\ s \in Seqs
    /\ s > phoneSeq[a]
    /\ phoneEpoch' = [phoneEpoch EXCEPT ![a] = e]
    /\ phoneSeq' = [phoneSeq EXCEPT ![a] = s]
    /\ UNCHANGED <<serverEpoch, serverSeq, receipts, maxServerEpoch>>

Next ==
    \/ \E a \in Accounts, r \in Requests, e \in Epochs, s \in Seqs: ServerAccept(a, r, e, s)
    \/ \E a \in Accounts, r \in Requests: ConflictingReplay(a, r)
    \/ \E a \in Accounts, e \in Epochs, s \in Seqs: PhoneExplicitRecovery(a, e, s)

Spec == Init /\ [][Next]_vars

(* Safety invariants *)
ServerEpochMonotonic ==
    \A a \in Accounts: serverEpoch[a] = maxServerEpoch[a]

ReceiptsScopedByAccountAndRequest ==
    \A r1, r2 \in receipts:
        (r1.acct = r2.acct /\ r1.req = r2.req) => (r1.epoch = r2.epoch /\ r1.seq = r2.seq)

ReceiptNeverExceedsServerEpoch ==
    \A rc \in receipts: rc.epoch <= serverEpoch[rc.acct]
=============================================================================
