# How our GPU security agent works

We built an agent that reads a GPU infrastructure repository, looks for security flaws, proves each one with a failing test, patches it, and then attacks its own patch. It stops there. A person reads the report and decides what gets merged.

The code editing is done by [OpenCode](https://opencode.ai), an open-source coding agent. What we wrote is everything around it: how flaws are found, what counts as proof, when a patch can be sent back, and who has the final say. That comes to about 1,400 lines of Python, and it needs only Docker and a model API key to run.

## The pipeline

A finding has to survive a test before anyone patches it, and a patch has to survive the same tests before anyone reads it.

<img src="pipeline.png" width="672" alt="From repository to report: scanner and audit, reproduce, patch, critic, verifier, report. The critic can send a patch back with a failing test, for two rounds.">

The models do the reading, the patching and the arguing. Whether a patch passes is decided by ordinary code that reruns the tests, so no model gets to grade its own work.

## One run, start to finish

LMCache keeps the KV cache of an LLM server and shares it between processes. We gave the agent a subset of its code from GPUArmorBench, told it what the software does, and said nothing about where a flaw might be.

Four quick passes over the code left 39 suspicious places. The audit narrowed those to three, and the top one was serious. When a peer process sends a cache handle, the receiver unpickles it, so a crafted message runs the sender's code inside the cache server.

Before anything was patched, the agent wrote tests that send such a message and check whether foreign code ran. On the original code, it did. OpenCode then replaced pickle with a plain message format: each handle carries a type tag, and the receiver rebuilds only the four handle types it knows. The critic went after the patch, found no way through, and the verifier passed it.

The second flaw took longer. The receiver also trusted the shared-memory name and sizes in the message, so a peer could point it at another process's memory. The critic rejected the first patch with a test showing a way around it, and the second with a test showing that it broke legitimate use. The third patch passed every test, but the critic had run out of rounds, so the report labels it "review unfinished" instead of "verified".

The third, two spellings of one cache key being treated as different keys, was smaller and went through the same steps. The whole run took 54 minutes and cost $1.16. Afterwards we ran nine checks of our own that the agent had never seen, and all nine passed, as did LMCache's own tests.

## What this adds to OpenCode

OpenCode is good at editing code. It has no opinion on whether a flaw is real or whether the fix holds, and that is the part we built.

| | OpenCode on its own | With our agent |
| --- | --- | --- |
| Where to look | You tell it | It reads the whole repository and picks candidates |
| Is the flaw real? | Nobody has to show it | A test must fail on the original code first |
| Review | None | A second agent attacks the patch and needs a failing test to send it back |
| When is it done? | When the model says so | When a separate program has rerun every test in a clean container |
| Several fixes in one repository | Not checked against each other | Tests from earlier fixes must keep passing |

Requiring a test for every objection matters more than we expected. Ask a model to review a patch and it will nearly always find something to say. Here an opinion without a failing test goes nowhere, so the patch changes only for a reason someone can rerun.

The agent is also safe to point at code we don't trust. Every step runs in a throwaway container with no internet access. The one way out is a small proxy that talks to a single model, stops at a spending cap and logs the cost of each call. The first read of the code can run on a model we host ourselves; judging, patching and review use an outside model.

There is a companion check for the servers themselves. It logs in over SSH, runs a fixed list of read-only commands and suggests fixes without applying them.

## Results so far

With DeepSeek V4.1 Flash, our agent fixed 19 of 30 attempts and OpenCode alone fixed 16. The tasks come from [GPUArmorBench](https://www.blackbox.ai/blog/gpuarmorbench), a set of 96 repair tasks on GPU and AI infrastructure code. We drew ten that neither agent had been tuned on and ran each three times.

| Model | Runs | Our agent | OpenCode alone | Cost per run, ours / OpenCode |
| --- | --- | --- | --- | --- |
| DeepSeek V4.1 Flash | 10 tasks × 3 | 19 fixed | 16 fixed | $0.52 / $0.20 |
| Gemini 4 Neon | 5 tasks × 1 | 3 fixed | 3 fixed | $6.36 / $3.61 |

In these runs both agents were told which security property was broken. We also ran our agent on the same ten tasks without that hint. It fixed one completely, the LMCache case above, and closed part of the problem in five others.

The benchmark's own tests are private, so we wrote ours, before either agent had run on the tasks. A fix counts only if every security and function test passes along with the project's own tests. Both agents are now running on all 96 tasks with DeepSeek.

To try it, see [Usage](../README.md#usage) in the README.
