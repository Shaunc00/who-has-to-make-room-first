# Lab code for "Who has to make room first?"

This code runs the lab's test plan and judges the records by its appendix. It started as a copy of the code of [Lab 1](https://github.com/Shaunc00/who-has-to-move-first).

| File | What it does |
| --- | --- |
| `run.py` | Runs the attempts and records them. It gives no verdicts |
| `lab-node.sh` | The commands `run.py` uses inside the two containers |
| `analyse.py` | Judges the records by appendix sections A to G. Needs no Docker |
| `test_analyse.py` | Tries `analyse.py` on `example-run` and on deliberately wrong copies of it |
| `test_run.py` | Stops `run.py` in several ways and checks that it keeps its records and cleans up. It also checks how `run.py` reads broken tools and how it waits. Uses a stand-in for Docker |
| `example-run/` | A trial run of one pass on an emulated machine, for testing only. **It is not evidence** |

It needs Docker, git and Python 3.6 or later, with no extra packages. It also needs the image built by the tool check.

```
python3 lab/test_analyse.py                      # a few seconds
python3 lab/test_run.py                          # about a minute
python3 lab/run.py --tool-check                  # attempts 1 and 3 once, marked TEST ONLY. About 4 minutes
python3 lab/run.py --approved GIT-REVISION       # the formal run: 18 attempts, about 25 minutes
python3 lab/analyse.py runs/RUN-ID               # verdicts
```

- `run.py` starts a formal run only from the exact approved revision, with no changed files, on the exact image that passed the tool check.
- Attempts 3 and 4 are silent for almost three minutes each, because the peer keeps trying. Do not interrupt them.
- If Docker, a container or a tool fails, the run stops, keeps its records and removes the containers. An unfinished capture is kept too, and marked as incomplete. It never repeats an attempt.
- If attempt 1 of any pass is not judged Connected by the full rules, the whole run stops. So it does if an attempt cannot start from a clean state.
- `analyse.py` never answers No to question 3. It lists the lines of the peer's log that a person has to read first.
- If `analyse.py` prints `TO REVIEW`, an IKE identifier of one attempt appears in another one, in a place it cannot recognise. The answers count only after the reviewer has read it.
- Ctrl-C, SIGTERM and SIGHUP stop the run in the same way. SIGKILL, a crash of the computer or a power cut cannot be handled: remove any containers and networks named `openlab2-*` by hand, and treat the run as interrupted.
- No private key leaves a container. The kernel listings leave out the session keys.
