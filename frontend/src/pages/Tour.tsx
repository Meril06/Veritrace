import { Link } from "react-router-dom";
import { PageHead, Section } from "../ui";

const STEPS: { claim: string; where: string; to: string; look: string }[] = [
  { claim: "Agents do the work; people decide.", where: "Firm in a day", to: "/day", look: "Click Run the day. Read the three counts, then open the Firm desk: only the cases that need a person are there." },
  { claim: "A person, not the agent, approves every risky step.", where: "Approver page", to: "/approve", look: "Each waiting step shows who proposed it and why a person is needed. Approve and reject are recorded under a name." },
  { claim: "Every claim is checked against the evidence.", where: "Any case, Case agent tab", to: "/services", look: "Open a case, then Case agent: the tool trace, verified claims, and any proposals the checker refused." },
  { claim: "An email cannot give the agent orders.", where: "Evaluation", to: "/evaluation", look: "Prompt-injection cases: the corpus results list how many of nine obeyed the planted instruction (0) and the failures." },
  { claim: "The record cannot be quietly changed.", where: "Any incident", to: "/", look: "Open an incident and its audit chain: each record carries the hash of the last, and Verify shows whether the chain still holds." },
  { claim: "It is cheaper and faster, with assumptions labelled.", where: "Economics", to: "/economics", look: "Measured numbers and labelled assumptions are shown apart. The side-by-side shows person time against an analyst by hand." },
  { claim: "Clients see what we did and what we did not know.", where: "Firm desk, Clients, Weekly report", to: "/desk", look: "Open a weekly report: cases, protective steps, and a list of every limit the firm disclosed." },
];

export default function Tour() {
  return (
    <>
      <PageHead kicker="For reviewers" title="Check the claims yourself" sub="Seven claims, and the page where each one can be checked. Everything here is synthetic, and no real system is touched." />
      <Section title="Seven claims">
        <ol className="list-none p-0 grid gap-3 max-w-[820px]">
          {STEPS.map((s, i) => (
            <li key={s.claim} className="card p-4">
              <div className="font-medium">{i + 1}. {s.claim}</div>
              <p className="text-sm my-1">{s.look}</p>
              <Link to={s.to} className="text-sm">Go to {s.where}</Link>
            </li>
          ))}
        </ol>
      </Section>
      <Section title="What this prototype does not claim">
        <ul className="list-disc pl-5 max-w-[820px]">
          <li>No accuracy claim on real attacks. The data is synthetic.</li>
          <li>Scripts are read as text and never run. Compiled programs and documents are not accepted.</li>
          <li>Some synthetic malicious cases get a finding but no automatic action. The pages list them.</li>
          <li>Cost and time-saved figures are labelled assumptions.</li>
        </ul>
      </Section>
    </>
  );
}
