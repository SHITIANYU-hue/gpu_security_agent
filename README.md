# GPU Security Agent

Finds security flaws in GPU infrastructure code (inference servers, schedulers, container runtimes) and on GPU servers, proves each code flaw with a failing test, patches it, and checks the patch independently. Patches are for a person to review. Nothing is merged automatically.

## How it works

[docs/architecture.md](docs/architecture.md) explains the design and walks through one real run.

```
inventory -> scanner (known CVEs, misconfigurations) ------------------------> report -> human review
          -> code audit -> reproduce -> patch (OpenCode) -> critic -> verifier -> report
                               |               ^               |
                               |               +- failing test +
                               +- does not reproduce: noted, no patch
```

- [OpenCode](https://opencode.ai), unmodified, writes the patches. The code in this repository does the rest.
- The critic can send a patch back only with a test that runs and fails.
- A new version of a patch replaces the old one only if it passes every test. If the review did not finish, the report says "review unfinished", not "verified".
- When one repository has several flaws, later patches must keep passing the tests of the earlier ones.
- Every run happens in throwaway containers without internet access. They can reach one model through a proxy that enforces a spending cap and logs every call.

## Usage

You need Linux on x86-64, Docker, Python 3.11 or later, and `OPENROUTER_API_KEY` in the environment. There are no Python packages to install.

```bash
# Once: download the OpenCode version we test with and check its checksum
./setup.sh

# Repair one GPUArmorBench task, given its security requirement
python3 -m gsa.cli run --agent guard --tasks real-19a --model deepseek/deepseek-v4.1-flash --cap 3 --minutes 90

# Find and fix flaws with no hint. --finder is the model that reads all the code first and tries to reproduce
python3 -m gsa.cli run --agent discover --tasks real-19a --model deepseek/deepseek-v4.1-flash --finder deepseek/deepseek-v4.1-flash --cap 5 --minutes 120

# The same, with a self-hosted model as the finder (Ollama at 127.0.0.1:11460, or set GSA_LOCAL_API).
# The main model takes over when the finder cannot reproduce a flaw
python3 -m gsa.cli run --agent discover --tasks real-19a --model deepseek/deepseek-v4.1-flash --finder local/MODEL --cap 5 --minutes 120

# Another OpenAI-compatible provider: set GSA_ALT_API and GSA_ALT_KEY and prefix the model with alt/.
# It must support tool calls. Cost is counted at OpenRouter's list price, with cached tokens at the cached price
python3 -m gsa.cli run --agent guard --tasks real-19a --model alt/gemini-4-neon --cap 8

# Baseline: stock OpenCode
python3 -m gsa.cli run --agent opencode --tasks real-19a --model deepseek/deepseek-v4.1-flash --cap 3 --minutes 90

# Read-only check of a GPU server. Suggests fixes and changes nothing
python3 -m gsa.host root@HOST --key KEYFILE --out runs/host
```

Results go to `runs/`. Run the tests with `python3 -m unittest tests.test_core`.

## Running the whole benchmark

```bash
# Every task, both agents. Start the same command again to resume
python3 -m gsa.batch --name full --agent guard opencode --model deepseek/deepseek-v4.1-flash --cap 3 --jobs 6

python3 -m gsa.grading regrade full                    # score the stored patches with your private tests
python3 -m gsa.grading compare full guard opencode     # solved, cost, time, and a paired test
```

The task images and source code are downloaded on first use. Six parallel jobs need about 12 CPU cores and up to 48 GB of memory. A run counts even if it ended at its own cost cap. It is repeated only if our program crashed or the provider or account failed.

GPUArmorBench keeps its official tests private, so a score needs tests of your own, one folder per task:

```
graders/TASK/sec_NAME.sh         security test: exit 0 = holds, 42 = violated
graders/TASK/fn_NAME.sh          functional test: must pass before and after the repair
graders/TASK/extra_NAME.sh       reported but not counted, for cases people could argue about
reference/TASK/files/PATH        a repair of your own, to prove the tests can be passed
```

`python3 -m gsa.grading check TASK` confirms that the security tests fail on the original code and that everything passes on your repair. Write the tests before you look at any patch. Our own tests and repairs are not in this repository: once public, they would be answers that a model can look up.

## Code

| File | What it does |
| --- | --- |
| `gsa/agents.py` | Patching, critic, verifier, and the OpenCode baseline |
| `gsa/discover.py` | The whole pipeline: inventory, scanner, audit, reproduction, report |
| `gsa/host.py` | Read-only GPU server check |
| `gsa/loop.py` | The model loop inside one stage |
| `gsa/sandbox.py` | Offline throwaway containers |
| `gsa/gateway.py`, `gsa/proxy.py` | Model access, spending cap, cost log |
| `gsa/tasks.py` | Loads GPUArmorBench tasks |
| `gsa/cli.py` | Runs agents on chosen tasks |
| `gsa/batch.py` | Runs agents on the whole benchmark, with resume |
| `gsa/grading.py` | Checks private tests, scores stored patches, compares two agents |
| `setup.sh` | Installs the pinned OpenCode build |

## Results

Compared with stock OpenCode on tasks from [GPUArmorBench](https://www.blackbox.ai/blog/gpuarmorbench) that were not used during development. Both agents got the same model, brief, spending cap and time limit.

| Model | Runs | This agent | OpenCode | Cost per run (this agent / OpenCode) |
| --- | --- | --- | --- | --- |
| DeepSeek V4.1 Flash | 10 tasks x 3 | 19 fixed | 16 fixed | $0.52 / $0.20 |
| Gemini 4 Neon | 5 tasks x 1 | 3 fixed | 3 fixed | $6.36 / $3.61 |

Without any hint about the flaw, the agent fully fixed 1 of the same 10 tasks and part of the problem in 5 others (DeepSeek, one run each).

The benchmark's official tests and grader are private, so these numbers come from our own tests, written before either agent ran on the tasks. They are not leaderboard scores. A task counts as fixed only if all security and functional tests pass and the repository's own tests still pass. A run of both agents on all 96 tasks with DeepSeek is in progress.
