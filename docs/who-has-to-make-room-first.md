# Who has to make room first?

A VPN peer moves to a post-quantum certificate, and its sign-in message outgrows the gateway’s default limit. In this lab, only a change at the gateway fixed it, and only the gateway’s log showed why sign-in failed.

## The question

ML-DSA is a standard post-quantum signature. Its certificates and signatures can take much more space than their classical counterparts. strongSwan limits the size of the sign-in message it accepts. In version 6.2.0, [the default is 10,000 bytes](https://github.com/strongswan/strongswan/blob/6.2.0/conf/options/charon.opt), and [the strongSwan project’s own slides](https://docs.strongswan.org/docs/latest/_attachments/IPsecWorkshop_Madrid_2025.pdf) already show an ML-DSA message above it.

So the size problem is known. What we wanted to know is what it means for a change that involves two organisations. **If one side moves to ML-DSA, does sign-in still work, which side has to act first, and which side can see why it failed?**

## The setup

Two Linux containers on one Apple silicon Mac, both running strongSwan 6.2.0, connect with IKEv2/IPsec. The peer starts every connection. The gateway trusts the old and the new root certificate from the start. Only two things change: which certificate chain the peer shows, and the size limit at one end. “Raised” means 20,000 bytes, a value that fits this lab, not a recommendation.

**This is not a quantum-safe tunnel.** Only the peer’s sign-in uses ML-DSA-65. The key exchange and the gateway’s certificate stay classical.

We ran six attempts, three times over, each time with new containers and new certificates. The questions and the rules for judging them are in [the test plan](https://shaunchen.sg/demos/who-has-to-make-room-first-test-plan), published before the run.

## Observed evidence

Run `openlab2-20261231T124049Z`, 31 December 2026. This is lab evidence, not a product certification.

| # | Peer shows | Size limit | Sign-in message | Result, 3 of 3 passes |
| --- | --- | --- | --- | --- |
| 1 | Old certificate | Default at both ends | 1,283 or 1,285 bytes | Connected |
| 2 | ML-DSA-65, no intermediate | Default at both ends | 9,201 bytes | Connected |
| 3 | ML-DSA-65, with intermediate | Default at both ends | 14,773 bytes | **Failed on size** |
| 4 | ML-DSA-65, with intermediate | Raised at the peer only | 14,773 bytes | **Failed on size** |
| 5 | Old certificate | Raised at the gateway only | 1,283 or 1,285 bytes | Connected |
| 6 | ML-DSA-65, with intermediate | Raised at the gateway only | 14,773 bytes | Connected |

**In this lab, moving the peer to an ML-DSA-65 certificate with one intermediate stopped sign-in at the default size limit** (attempt 3). Without the intermediate, the message fitted with 799 bytes to spare (attempt 2).

![Bar chart of the sign-in message size. Old certificate up to 1,285 bytes, ML-DSA-65 without an intermediate 9,201 bytes, ML-DSA-65 with an intermediate 14,773 bytes. The default limit is 10,000 bytes. Only the last message is over it, and it fails at the default.](message-sizes.svg)

**In this lab, the gateway had to act first, and it could do so early.** Raising the limit at the peer did not help (attempt 4). Raising it at the gateway did (attempt 6), and the old certificate still connected with the raised limit (attempt 5). So the gateway could be prepared before the peer moved.

**In this lab, only the gateway’s log gave size as the reason.** The peer sent its message six times, got no answer, and gave up after about 165 seconds with “peer not responding”. An operator could easily take that for a network fault.

We also saw two things that make this harder to diagnose:

- **The gateway’s log did not say who was trying to sign in.** Its lines about the failed sign-in show the peer’s address, but not its name or certificate.
- **The gateway’s log went quiet first.** It dropped the unfinished session after about 30 seconds. The peer’s last two sends still reached the gateway, but this lab’s log settings left no line about them.

![Timeline of a failed sign-in. All times are approximate, in seconds after the first send. The peer sends its message at about 0, 4, 11, 24, 48 and 90 seconds and gives up at about 165. The gateway logs a size error for the first four sends, drops the session at about 30, and logs nothing more about this sign-in.](failed-sign-in.svg)

## What this means for a change plan

A move to ML-DSA on one side can depend on a limit on the other. Before a peer moves, these questions are worth asking:

1. **How large will the sign-in message be?** Measure it with the real chain. In this lab, the sign-in message was 5,572 bytes larger with the intermediate chain.
2. **How large a message does the other side accept,** and who can change that?
3. **Can the other side raise its limit before you move?** In this lab, the old certificate still worked on a fresh connection after the gateway limit was raised. In the failed attempts, the gateway rejected the message before authenticating the peer.
4. **Who watches the gateway’s log during the change,** and do they know the peer’s address? In this lab, the useful lines came in the first 30 seconds.

## How it was checked

One person and three AI agents did the work, each in a separate role. The architect agent wrote the plan and the code. The runner agent ran the approved version. The reviewer agent checked the plan and the code before the run, and judged the raw records of all 18 attempts afterwards. **Its verdicts matched the automatic ones.** It also read all six peer logs of the failed attempts itself, to confirm that none gave size as the reason. The Principal, Shaun Chen, approved the run and accepted the finding.

Three things you should know:

- **The run was started twice.** The first start was cut off after about three seconds, before any sign-in. The runner agent put this down to the tool that had launched it, but the records do not show the cause. The start produced no result, and its records are kept. The Principal then approved a second start with the same code and the same rules. Only that run counts.
- **We had a good idea of the outcome.** The plan lists the trials we made before the run. They shaped what we expected, and none of them counts as evidence.
- **The two log observations had no rule in advance.** What the gateway’s log did not say, and when it went quiet, is what we noticed in the records. The reviewer agent confirmed both.

The code and the records are in this repository.

## Limitations

- **Product:** one open-source product and one version, at both ends. Limits, defaults and logs may differ on other products.
- **Environment:** two containers on one machine, with no real network faults and no small packet limits.
- **Direction:** only the peer moved. In strongSwan’s source code, the limit belongs to whichever side receives the large message. If the gateway moves to ML-DSA, the peer’s limit should matter instead. We did not test that.
- **Clean starts:** every attempt was a new connection. We did not test a live migration, or whether changing the limit interrupts existing tunnels.
- **Certificates:** synthetic, with short names and one intermediate. Real chains will have other sizes. Only ML-DSA-65 was tested, no other ML-DSA size and no composite certificates.
- **Trust:** the gateway already trusted the new root. [Lab 1](https://shaunchen.sg/demos/who-has-to-move-first) looks at what happens when it accepts only the old issuer.
- **Use:** no claim about production, safety or operational technology (OT) sites.
- **Repeatability:** nobody outside the project has repeated this yet, so we do not call it reproducible.

## Related

- [Test plan: Who has to make room first?](https://shaunchen.sg/demos/who-has-to-make-room-first-test-plan) The full method, the exact rules and the limits.
- [Who has to move first?](https://shaunchen.sg/demos/who-has-to-move-first) Lab 1, about changing the certificate issuer.

## Sources

1. [strongSwan 6.2.0 settings](https://github.com/strongswan/strongswan/blob/6.2.0/conf/options/charon.opt), for the default of `charon.max_packet`
2. [strongSwan 6.2.0 source, message handling](https://github.com/strongswan/strongswan/blob/6.2.0/src/libcharon/encoding/message.c), for where the limit applies
3. [IKEv2 signature authentication using ML-DSA](https://docs.strongswan.org/docs/latest/_attachments/IPsecWorkshop_Madrid_2025.pdf), slides by Andreas Steffen, July 2025. Slide 12 shows a message of 10,592 bytes
4. [What’s new in strongSwan 6.2](https://docs.strongswan.org/docs/latest/news/whatsNew.html), for ML-DSA support

*Independent research on a synthetic lab. Views are personal, not my employer’s. This work is not affiliated with or endorsed by the strongSwan project.*
