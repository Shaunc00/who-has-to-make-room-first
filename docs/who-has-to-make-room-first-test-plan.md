# Who has to make room first? Open test plan

Shaun Chen · Version 1.0, fixed on 31 December 2026, before the run

**This plan tests what happens when a VPN peer moves to a post-quantum certificate, ML-DSA-65, while both ends keep their default message-size limit.** It asks whether sign-in still works, which side has to act first if it does not, and which side can see why. It uses open-source software at both ends, so anyone can check the method and repeat it.

## Questions

1. **Does size stop the sign-in?** With default settings, does moving the peer to an ML-DSA-65 certificate with one intermediate stop sign-in because of size?
2. **Who has to act first?** Is the gateway the side that must raise its limit, and can it do so before the peer moves?
3. **Who can see why?** When sign-in fails on size, is the reason only in the gateway's log, or also in the peer's?

This is a synthetic lab with one product. **It does not test a quantum-safe tunnel.** Only the peer's sign-in uses ML-DSA. The key exchange and the gateway's own certificate stay classical.

**What is already known.** strongSwan's default limit of 10,000 bytes is documented, and others have reported that ML-DSA certificates can exceed it. This lab adds the order of change and what each side sees.

## Setup

| Part | Choice |
| --- | --- |
| VPN software | strongSwan 6.2.0 at both ends, the upstream release without changes. Release file SHA-256: `d67e527b9d5c4293e5f018e58736e2617f51a2c1761665ca1b6ff34cf3a0421c` |
| Cryptography library | OpenSSL 3.5.10 |
| Host | An Apple silicon Mac running Docker 29.2.1, with Linux kernel 6.12.69. The Linux kernel provides IPsec. The run uses the exact image that passed the tool check |
| Containers | One gateway and one peer, from the same image |
| IKEv2 and ESP | AES-256-GCM, PRF SHA-384, ECP-384, all set explicitly |
| Sign-in method | Certificates at both ends, set explicitly |
| Identities | `gateway.lab.invalid` and `peer.lab.invalid` |

**Certificates,** created for each pass and thrown away afterwards:

| Name | Chain | Algorithm |
| --- | --- | --- |
| Gateway | `gateway-ca`, then the gateway | ECDSA P-256 |
| **Old** | `old-root`, then `old-inter`, then the peer | ECDSA P-256 |
| **New, direct** | `new-root`, then the peer | ML-DSA-65 |
| **New, with intermediate** | `new-root`, then `new-inter`, then the peer | ML-DSA-65 |

- **The gateway has both roots installed from the start,** names no CA for this peer, and has neither intermediate. The peer sends its intermediate, as it would in practice.
- **The peer has one ECDSA key and one ML-DSA-65 key.** Both new certificates use the same key.
- **Two things change between attempts:** the chain the peer shows, and the limit `charon.max_packet` at one end. "Default" means the setting is absent, which gives 10,000 bytes. "Raised" means 20,000.
- **Everything else stays at strongSwan's defaults,** including message splitting and retries.
- **Traffic outside the tunnel is blocked,** so a ping cannot succeed over the ordinary network.

## Attempts

Each attempt starts both ends fresh and makes one sign-in, started by the peer.

| # | Peer shows | Size limit | Why we run it | Expected |
| --- | --- | --- | --- | --- |
| 1 | Old | Default at both ends | Working baseline | Connects |
| 2 | New, direct | Default at both ends | How close is ML-DSA without an intermediate? | Connects, near the limit |
| 3 | New, with intermediate | Default at both ends | The peer moves alone | Fails on size |
| 4 | New, with intermediate | Raised at the peer only | Can the peer fix it alone? | Fails on size |
| 5 | Old | Raised at the gateway only | Can the gateway prepare early? | Connects |
| 6 | New, with intermediate | Raised at the gateway only | The gateway has prepared, then the peer moves | Connects |

We run the sequence three times, each with new containers and certificates. That makes 18 attempts.

**These expectations are informed, not blind.** The architect agent read the source code and tried all six attempts several times on an emulated machine, to check the wording of the log lines and to test the code. On the Mac, the runner agent tried attempts 3 and 6 once on 29 December, as a feasibility check, and attempts 1 and 3 once on 31 December, to check the final code. The last trial on each machine went as the table expects. None of the trials is part of the run, and we do not report their results as evidence.

## Rules for the result

The appendix gives the exact fields and log lines, and it decides if the two ever differ. The analysis code must apply it exactly, and is tested first with deliberately wrong records.

- **Connected** means that both ends show the same single tunnel, the gateway accepted the expected certificate chain and algorithm, and five of five test pings cross the tunnel.
- **Failed on size** means that the peer sent a sign-in message larger than 10,000 bytes, the gateway logged that the message exceeds its 10,000-byte limit, the gateway sent no reply to that request, the peer gave up after its normal retries, and there is no tunnel.
- **Anything else is Unresolved,** including a failure with another reason.

| Question | Yes if | No if |
| --- | --- | --- |
| 1 | 1 connects, 3 fails on size, 6 connects | 1 and 3 connect |
| 2 | 3 and 4 fail on size, 5 and 6 connect | 3 fails on size and 4 connects |
| 3 | 3 and 4 fail on size, and neither peer log gives size as the reason | 3 and 4 fail on size, and at least one peer log gives size as the reason |

- **All three passes must agree.** In every other case, a question is Unresolved.
- **The comparison must be fair.** If anything other than the peer's chain and the size limit differed within a pass, all three questions are Unresolved. Appendix F lists the checks.
- **If attempt 3 connects, question 2 does not apply.** We then report it as Unresolved, with that reason.
- **Attempt 2 decides no question.** We report its size and verdict either way.

**Also recorded, without a verdict:** the size of each sign-in request and its number of pieces, how long the peer kept trying, when the gateway dropped the unfinished session, and whether the gateway's log names the peer.

## How the run works

1. **Qualify the host.** A tool check builds the image and tests one tunnel with a throwaway key. Done on 29 December 2026.
2. **Review this plan.** Done on 31 December 2026.
3. **Build and test offline,** including deliberately wrong records. Review the code. Done on 31 December 2026, after five rounds. The list of the reviewed files, `LAB-FILES.sha256`, has the SHA-256 `dca9cb37737e323f81f2f53a291bbd59fdd27cd814d955fcf3032e9cca1500a9`. We plan to publish the code with the result, so that anyone can check that it is the same.
4. **Publish this plan.** Only then can the Principal approve the run. These are two separate decisions.
5. **Run** once: attempts 1 to 6, three times, about 25 minutes.
6. **Seal, analyse and review** the raw records.

**Stop rules.** If attempt 1 is not judged connected in any pass, the whole run stops. If the host, a container or a tool fails, the whole run stops too, and so it does if an attempt cannot start from the state in appendix B. No attempt is ever repeated. The records so far, including an unfinished capture, are kept, marked as incomplete, sealed and reported, and only the Principal can approve a second run. No rule changes once the run has started.

## Roles

One person and three AI agents. No agent approves its own work.

| Role | Does | Does not |
| --- | --- | --- |
| Principal (Shaun Chen) | Sets the scope, approves the run, accepts the finding | – |
| Architect agent | Writes this plan, the test code and the analysis code | Approve or review its own work |
| Runner agent | Runs the approved version and returns the records | Change code, rules or records |
| Reviewer agent | Checks the plan and code before the run, and the raw records afterwards | Write or run the test |

## What we will publish

The result, whichever way it goes.

| Outcome | What we will say |
| --- | --- |
| Question 1 is yes | In this lab, moving the peer to an ML-DSA-65 certificate with one intermediate stopped sign-in at the default size limit |
| Question 2 is yes | In this lab, raising the limit at the peer did not help, raising it at the gateway did, and the old certificate still connected with the gateway's limit raised |
| Question 3 is yes | In this lab, only the gateway's log gave size as the reason. The peer got no answer to its sign-in request |
| Attempt 2 fails on size | In this lab, even an ML-DSA-65 certificate without an intermediate did not fit |
| Anything Unresolved | What we saw, and why we could not settle it |

## Limits

- **Every attempt is a clean start.** The lab compares settings. It does not measure a live migration, or whether changing the limit interrupts existing tunnels.
- One open-source product at both ends, one version, on one machine, without real network faults or small packet limits.
- Only ML-DSA-65. No ML-DSA-44 or -87, and no composite certificates.
- **The limit belongs to the side that receives the large message.** Here that is the gateway, because the peer moves. If the gateway moves to ML-DSA, the peer's limit should matter. That is an expectation from the source code, not something this lab tests.
- 20,000 bytes is a value that fits this lab. It is not a recommendation.
- Synthetic certificates. No claim about real certificate authorities, production, safety or operational technology (OT) sites.

## Appendix: exact verdict definitions

**Lab 1's published appendix applies, with the changes below.** It is fixed at version 1.0.1 of the [Lab 1 repository](https://github.com/Shaunc00/who-has-to-move-first/blob/v1.0.1/docs/who-has-to-move-first-test-plan.md). Its sections E and F, and everything about attempt 9, do not apply here. Sections E and F below are new.

### A. Tags and records

Lab 1's section A applies, with these changes:

1. Every attempt has only step 0.
2. The records also include, for both ends, before and after:
   - `strongswan.conf`, with `max_packet = 20000` at the end that this attempt raises and no `max_packet` line at the other
   - **the installed CA certificates:** the files in strongSwan's CA folder, with their SHA-256 fingerprints
   - **the loaded CA certificates:** those that `swanctl --list-certs` shows

   The settings and the installed CA files do not change during the attempt. The loaded list at the gateway may gain one learned intermediate, as section D explains.
3. The gateway's connection names no CA in every listing. This replaces Lab 1's rule about the CAs it names.
4. **Session names.** Lab 1 requires every session name in a log to be the attempt's tag. In a failed attempt the gateway never matches the connection, so its log has exactly one session, with a number and no name, for example `<1>`. strongSwan calls it `(unnamed)[1]`. This is allowed at the gateway only, for attempts judged failed on size only, and section E ties that session to the capture. The peer's log still uses the tag, and so does the connection the gateway has loaded.
5. Lab 1's rule that the gateway logs `selected peer config` exactly once applies only to attempts judged connected.

### B. Attempts, counting and waiting

Lab 1's section B applies to attempts 1 to 8 there, and so to all six here, with these changes:

1. **Counting messages in a capture.** This replaces Lab 1's bullet on the same subject. The capture is taken at the gateway, so it shows what arrived there.
   - A message is identified by its two IKE identifiers, exchange type, message number, whether it is a request or a response, and which end sent it.
   - Each message has one form only: either whole, or in pieces that all state the same total M.
   - A message in pieces is complete only if every piece from 1 to M is in the capture. Pieces may arrive in any order.
   - Repeats of a whole message, or of the same piece, must be identical from the IKE header onward. They count as one.
   - Anything else makes the attempt Unresolved: two forms, two totals, a missing piece, a piece number outside 1 to M, or two different versions of the same message or piece.
2. **Waiting.** The initiate command has a 200-second limit, because the peer needs about 165 seconds to give up. When the command has ended, the test code reads only the session lists and the kernel's IPsec state, at both ends, once a second. The wait ends when they show either one matching tunnel (section C, points 1 to 5, with all counters at zero) or nothing at all (no session of any kind and no IPsec state), or after 20 seconds, counted once for all readings together. These conditions only end the wait. They are not part of a verdict. A reading counts only if both ends were read within the limit. The last one that counts and the reason why the wait ended are kept. Then come five test pings, once, then the final listings, then the end marker, and the capture is closed. Sections C to E are applied only to those final records.
3. **Before each attempt,** Lab 1's five conditions hold, with "names no CA" in place of the fourth.

### C. Connected

Lab 1's section C applies. In point 6, the counters rise by exactly five each way from the last reading before the pings to the final listing, for the same tunnel.

### D. Which chain was used, for each attempt judged connected

Point 1 also applies to attempts judged failed on size.

1. Just before the sign-in, we record the SHA-256 fingerprint, serial number, issuer, subject, alternative name, key algorithm and public-key fingerprint of the peer's certificate, and that it matches the loaded private key. The certificate and its algorithm are the ones in the attempts table. The peer has `old-inter` or `new-inter` loaded only when its chain uses it.
2. The peer logs `sending end entity cert` exactly once, and the gateway logs `received end entity cert` exactly once.
3. For a chain with an intermediate, the peer logs `sending issuer cert`, and the gateway logs `received issuer cert` and `using untrusted intermediate certificate`, each exactly once and with that intermediate's name. For "New, direct", none of these lines appears.
4. **What the gateway learned.** Its certificate list after the sign-in has exactly one peer certificate that the list before does not, with the fingerprint from point 1. For a chain with an intermediate, the list of loaded CA certificates also gains exactly that intermediate, with the fingerprint recorded for this chain. It is not installed as a file, and point 3 shows that the gateway treated it as untrusted. For "New, direct", no CA certificate is gained.
5. For this session, the gateway logs `using trusted ca certificate` exactly once, with the root of the chain shown.
6. The gateway logs `authentication of 'peer.lab.invalid' with ECDSA_WITH_SHA256_DER successful` for the old chain, or `… with ML_DSA_65 successful` for a new one, exactly once.
7. The capture shows exactly one `IKE_SA_INIT` request and response, then exactly one `IKE_AUTH` request and response, all complete and in one IKE session. The peer sends both requests.
8. **Size.** If the peer logs `splitting IKE message (N bytes) into M fragments`, it does so once, the captured `IKE_AUTH` request has M pieces, and the gateway logs `reassembled fragmented IKE message (N bytes)` once. The size is N. If the peer logs no such line, the request is whole, its size is the length in its IKE header, and we report it as one piece.

### E. Failed on size

All of these hold.

**What the peer sent**

1. The peer logs `sending end entity cert` exactly once. For a chain with an intermediate, it also logs `sending issuer cert` exactly once, with that intermediate's name. For "New, direct", that line does not appear.
2. The peer logs `splitting IKE message (N bytes) into M fragments` exactly once, and N is more than 10,000.
3. After that line, the peer logs `retransmit 1 of request with message ID 1` to `retransmit 5 …`, once each and in order, then `giving up after 5 retransmits` once, then `establishing IKE_SA failed, peer not responding` once.

**What reached the gateway**

4. The capture shows one IKE session: one `IKE_SA_INIT` request and response, and one `IKE_AUTH` request from the peer, in the M pieces of point 2. **The verdict rests on the first send only:**
   - The first send starts at the peer's `splitting` line and ends before its `retransmit 1` line. Between the two, the peer logs exactly M `sending packet` lines.
   - The capture shows each piece from 1 to M exactly once from the logged second of the `splitting` line, inclusive, to the logged second of `retransmit 1`, exclusive. No piece arrives earlier. The first second must come before the other. Both containers use the clock of the same host. The peer had sent each piece only once by then, so the first send reached the gateway complete.
   - We report how many copies of each piece arrive later, but the verdict does not use them, and we do not claim that every repeat arrived complete. Section B, point 1 still applies to them.
5. **The gateway sends no other IKE message.**

**Why the gateway dropped it**

6. The gateway logs `fragmented IKE message exceeds the maximum packet size of 10000 bytes`, tied to this request in two ways:
   - **To a piece.** For each such line, the line before it from the same worker thread and the same session is `parsed IKE_AUTH request 1 [ EF(k/M) ]`, with the M of point 2.
   - **To the complete first send.** In the same interval, the gateway logs `parsed IKE_AUTH request 1 [ EF(k/M) ]` exactly once for every k from 1 to M, and at least one size line. It logs no piece and no size line earlier. So the gateway held no pieces before the first send, and this rejection comes from the first send, which arrived complete.
7. After its `IKE_SA_INIT` response, the gateway logs nothing for this session except these lines: packets sent and received, `parsed IKE_AUTH request 1 [ EF(k/M) ]`, `received fragment #k of M, waiting for complete IKE message`, `received duplicate fragment #k`, the size line of point 6, and one `deleting half open IKE_SA (unnamed)`. Any other line could be a second cause, so it makes the attempt Unresolved.

**No tunnel**

8. In the final records, neither end lists an IKE or IPsec session, neither kernel holds an IPsec state, zero of five test pings pass, and the capture shows no ESP packet. The gateway's loaded certificates are the same as before, so it learned none from the peer.

**For question 3,** we read every line of the peer's log for this session. Size words are `maximum packet size`, `max_packet`, `too large`, `too big`, `exceed`, `size limit` and `oversize`, in any case.

- **The peer's log gives size as the reason** only if one line after the `splitting` line says that the other end refused this `IKE_AUTH` request because it was larger than the other end's limit. **The analysis code never decides this.** It lists every line that has a size word, and every unexpected line after the `splitting` line. Question 3 then stays Unresolved until the reviewer has read them, and only the reviewer can answer No.
- **It does not** if no line has a size word, and every line after the `splitting` line is a packet sent, a piece generated, or one of the lines in point 3.
- **Anything else is unclear,** for example a size word about the peer's own limit. Question 3 is then Unresolved, unless the other peer log in the same pass gives size as the reason. One such log is enough for No, as the table says.

In the 6.2.0 source we found one log line about this limit, and only the receiving side writes it. So a No would be a surprise.

The size in the `splitting` line itself does not count. It says how much the peer sent, not why nothing came back.

### F. A fair comparison

Within each pass, all of these hold for all six attempts. If one does not, questions 1 to 3 are Unresolved.

1. **Chain.** Attempts 1 and 5 use the same peer certificate and the same intermediate, by SHA-256 fingerprint. So do attempts 3, 4 and 6. Attempts 2, 3, 4 and 6 use the same peer public key.
2. **Trust.** The CA certificates **installed** at the gateway are exactly `old-root` and `new-root`, with the same fingerprints before and after every attempt. Before each sign-in, its **loaded** CA certificates are exactly those two, so no intermediate is left over from an earlier attempt. Afterwards, they are exactly those two, each once, and at most the intermediate that point D.4 allows. At the peer, the installed and the loaded CA certificates are the same before and after: `gateway-ca` and, only where its chain uses one, that one intermediate. Neither end has any other certificate loaded, apart from its own and the one it received from the other end.
3. **Gateway identity.** The gateway uses the same certificate.
4. **Software.** The image is the same, and each end logs the same list of loaded plugins.
5. **Connection settings.** With the attempt's tag taken out, each end's `swanctl.conf` is the same in all six attempts, before and after. So is the connection that strongSwan has loaded from it.
6. **Daemon settings.** Each end's `strongswan.conf` is the same in all six attempts, before and after, apart from the one `max_packet` line in the table. Neither `strongswan.conf` nor `swanctl.conf` has an `include` line, no other settings file is read, and strongSwan starts after the file is written. So the file is the whole configuration in force.

### G. Everything else

Lab 1's section G applies unchanged: whatever is missing, unreadable or appears more often than stated makes the attempt Unresolved.

- **Empty is not the same as unreadable.** A list of sessions or kernel states counts as empty only if its command succeeded and its text has the expected form.
- **Shared sessions.** Lab 1 makes two attempts that share a tag or an IKE session Unresolved. Two attempts share an IKE session if the same identifier is in the initiator's field in both. This also applies if a damaged or unfinished record still shows it there. The same value in the responder's field means nothing. If a record shows the value where the field is not certain, that is no proof either way. The analysis code marks it, and its answers count only after the reviewer has read it and decided.

## Sources

- strongSwan 6.2.0 source: [default limit](https://github.com/strongswan/strongswan/blob/6.2.0/conf/options/charon.opt), [the size check](https://github.com/strongswan/strongswan/blob/6.2.0/src/libcharon/encoding/message.c), [retries](https://github.com/strongswan/strongswan/blob/6.2.0/src/libcharon/sa/ikev2/task_manager_v2.c)
- [What's new in strongSwan 6.2](https://docs.strongswan.org/docs/latest/news/whatsNew.html), for ML-DSA support
- [IKEv2 signature authentication using ML-DSA](https://docs.strongswan.org/docs/latest/_attachments/IPsecWorkshop_Madrid_2025.pdf), slides by Andreas Steffen of strongSwan, July 2025. They show a sign-in reply of 10,592 bytes with an ML-DSA-65 certificate that is signed with ML-DSA-87
- [RFC 7383](https://datatracker.ietf.org/doc/rfc7383/), on sending IKEv2 messages in pieces
- [Lab 1: who has to move first?](https://shaunchen.sg/demos/who-has-to-move-first)

*Independent research on a synthetic lab. Views are personal, not my employer's. This work is not affiliated with or endorsed by the strongSwan project.*
