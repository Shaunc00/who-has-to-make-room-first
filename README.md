# Who has to make room first?

A small lab about moving a VPN peer to a post-quantum certificate. It tests whether sign-in still works at the default message-size limits, which side has to act first, and which side can see why it fails. Both ends run strongSwan 6.2.0 in containers.

> [!WARNING]
> **For lab use only. Every certificate, name and address here is synthetic.**
>
> - **This is not a quantum-safe tunnel.** Only the peer's sign-in uses ML-DSA-65. The key exchange and the gateway's certificate stay classical.
> - **Do not use these certificates, settings or scripts on a real network.** The certificate authorities were made for this test and nobody maintains them. There is no revocation checking.
> - **The raised limit of 20,000 bytes is a test value,** not a recommendation.
> - **The lab keeps strongSwan 6.2.0,** because that is the version we tested. It was the newest release when we published this, but later releases may fix vulnerabilities found since. See the [strongSwan releases](https://github.com/strongswan/strongswan/releases). Do not use the image for anything else.
> - The containers run with the `NET_ADMIN` capability, on a private Docker network with no route out. Use a machine where that is acceptable.
> - The lab shows how one version of one product behaved on one machine. It is not a product certification or advice for a production change.

## Start here

| If you want to | Go to |
| --- | --- |
| Read the result | [Result page](docs/who-has-to-make-room-first.md) |
| Read the method and the exact rules | [Test plan](docs/who-has-to-make-room-first-test-plan.md) |
| Check the published verdicts yourself | [Check the records](#check-the-records). It needs no Docker |
| Run the lab yourself | [Repeat the lab](#repeat-the-lab) |

## What is in each folder, and its licence

| Path | Contents | Licence |
| --- | --- | --- |
| `README.md` | This page | CC BY 4.0 |
| `docs/` | The result page, the test plan and the diagrams | CC BY 4.0 |
| `evidence/` | The sealed records of the published run, the automatic verdicts, what is left of the first start, and the report of the preflight. This includes the saved copies of the configurations | CC BY 4.0 |
| `lab/`, except the next two rows | The code that ran the test and judged the records, and its tests. `run.py` writes the strongSwan configurations | MIT |
| `lab/README.md` | Notes on the code | CC BY 4.0 |
| `lab/example-run/` | A trial run that the tests use. **It is not evidence** | CC BY 4.0 |
| `preflight/` | The build file, and the script that builds the image and checks your machine | MIT |
| `repeat/` | A script that repeats the lab on your own image | MIT |
| `.gitattributes`, `.gitignore` | Settings for git | MIT |

The full texts are in [`LICENSE`](LICENSE) (MIT) and [`LICENSE-CONTENT`](LICENSE-CONTENT) (CC BY 4.0). Copyright 2026 and 2027 Shaun Chen.

To credit the text, diagrams or records: *“Who has to make room first?” by Shaun Chen, licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).* Add a link to this repository, and say if you changed anything.

**strongSwan is not included.** This repository holds no strongSwan source code or binaries, and we publish no container image. When you build the image, the build file downloads the 6.2.0 release from the strongSwan project and checks its SHA-256 hash. The base image and the other packages come from Debian. All of them keep their own licences. strongSwan is released under the GPLv2, so if you pass on an image that you built, check what those licences ask of you.

## Check the records

You need Python 3.6 or later.

```
python3 lab/test_analyse.py
python3 lab/analyse.py evidence/openlab2-20261231T124049Z
```

The first command tests the analysis code on deliberately wrong records. This took between half a minute and three minutes on our machines, so it can look stuck. The time given in `lab/README.md` is too short. The second command takes a few seconds. It checks the seal and judges all 18 attempts again. It writes the two verdict files again, and `git status` should then show no change.

The automatic result never decides question 3 alone if a peer log has a line that needs reading. Here it found none, and the reviewer agent read all six logs of the failed attempts as well.

A seal shows whether the records changed after they were sealed. It cannot prove how they were made. To check that for yourself, repeat the lab.

## Repeat the lab

You need Docker, git, Bash, OpenSSL, Python 3.6 or later, and a clone of this repository. Building the image needs internet access, because it downloads packages and the strongSwan source. The published run used Docker on an Apple silicon Mac. Earlier trials included an emulated machine.

```
./preflight/preflight.sh
python3 repeat/repeat.py run
python3 repeat/repeat.py judge runs/RUN-ID
```

1. **The preflight** builds the image and checks that your machine can carry a tunnel, on a private Docker network. Go on only if it reports `QUALIFIED`. If it says `NOT STARTED`, the names it needs are already in use in Docker. It then leaves everything as it is.
2. **The run** makes 18 attempts. The published run took about 20 minutes. Six attempts are meant to fail, and each is silent for almost three minutes. Keep the computer awake and leave it alone until the run ends.
3. **The judging** applies the rules of the test plan to your records. Replace `RUN-ID` with the name of the folder in `runs/`.

**Start the run in a normal terminal window.** Our first start was cut off after about three seconds. The runner agent reported that its tool stopped programs in the background.

Your image will not be identical to ours. The strongSwan release and the base image are fixed, but Debian's other packages may be newer. `run.json` in each run folder records the versions used. `repeat.py` accepts your own image and uses the published code for everything else.

Nobody outside the project has repeated the lab yet, so we do not call it reproducible. **If you repeat it, please open an issue with your verdict files, whatever the result.**

## About the records

- **The run was started twice.** `evidence/first-start/` holds what is left of the first start, which ended before any sign-in. Its `SHA256SUMS` was made afterwards, because that start never reached its own sealing step. Two files there only say that a helper command was not found. Nothing from the first start counts as a result.
- **No private keys.** The keys never left the containers. The containers were removed after each pass, and after the first start. The listings leave out the session keys.
- **Seal of the published run.** The SHA-256 of `evidence/openlab2-20261231T124049Z/SHA256SUMS` is `b5e361e17cf2a33e621e55c0d3c6026e2682eec3fecadf000c712d9eedf7ea68`.
- **The code is the one the plan names.** The SHA-256 of `lab/LAB-FILES.sha256` is `dca9cb37737e323f81f2f53a291bbd59fdd27cd814d955fcf3032e9cca1500a9`, as in step 3 of “How the run works”. It lists every other file in `lab/`.
- **Revision.** The records name revision `7c24c2b1f9c5e19dd39979221b6478958eace9bb` of a private working repository, which you will not find here. To check that this is the same code, compare the files in `lab/` with the hashes in the run's `run.json`.
- **One link in the plan was corrected after the plan was published.** The address of the strongSwan slides in its sources did not open. The copy in `docs/` has the new address. The copy that the run was made from has the old one, and nothing else differs.
- **Newer preflight script.** The script in `preflight/` does not start if the names it needs are in use, and it removes only what it created itself. An earlier version, with the same tests, produced `evidence/preflight-report.txt`. That version called itself “tool check”. The build file has not changed.

*Independent research on a synthetic lab. Views are personal, not my employer's. This work is not affiliated with or endorsed by the strongSwan project.*
