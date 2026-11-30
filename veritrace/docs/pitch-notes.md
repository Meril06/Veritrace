# Pitch notes

**Track A2 (full-stack AI firm), one line.** VERITRACE is an AI-run managed security firm: the agent does the whole analyst job (investigate, decide, propose fixes, write the client report) and people only approve changes. It investigates a suspected phishing incident like a small service firm: it ties every conclusion to evidence, has a separate reviewer challenge it, makes people approve every change, checks that each change really happened, and refuses to say "done" when it is not.

**Problem.** Small teams get incident reports they cannot investigate quickly, and AI tools that sound sure without showing evidence.

**What is different.**
- Evidence integrity first: hashed uploads, a tamper-evident audit ledger per incident.
- Conclusions are qualified and traceable; missing evidence is listed as a gap, not guessed.
- An independent quality gate and a verifier; completion is judged on nine dimensions.
- Humans approve; the sandbox only simulates changes.

**What we measured.** Run the Evaluation page and quote its numbers as shown, with the counts. Current local run: 6 cases; approval rules 16 of 16; evidence attribution 42 of 42; reviewer detection 13 of 18; verification accuracy 17 of 21; false negatives 2 of 14 (tool-failure fallback case).

**What we do not claim.** No accuracy on real attacks. Six author-written synthetic cases, keyword-based ground truth, simulated failures. The reviewer does not assess email-authentication claims. Phishing is the only service built; others are listed as coming soon.

**Where the AI is.** A language model (when configured) drives the case: it chooses which tools to call, which evidence to read, which actions to propose and what to say. The rules are the verifier, not the analyst. Any claim that cites a missing record, names an address not in the evidence, says "confirmed", or misstates a hypothesis label is rejected and shown in the trace. Any action whose target is not in the evidence is refused before it reaches the approval queue. With no model, the same tools run on a rule planner, so the product never depends on one vendor or one network call.

**Questions to expect.** "Is it AI?" Yes: a model runs the investigation. The deterministic verifier is what makes it trustworthy. "What if the model is wrong or manipulated?" See the prompt-injection sample: the email orders the assistant to block the resolver; the verifier and gate refuse, the trace shows it. "Can it act on real systems?" No; sandbox only.
