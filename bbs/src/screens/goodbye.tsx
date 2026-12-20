// GOODBYE (design doc 22 §6.4, §6.6): `NO CARRIER`, the Join hg line, and
// `(R) REDIAL`. The site's header and footer stay. The shell draws it in
// place of the screen on `(G)`; it has no address of its own.
//
// The CRT switching off (§6.6, 700 ms) belongs to the animation: it finds
// this screen by `.bbs-goodbye` (on the monitor, `.bbs-monitor:has(...)`),
// and `NO CARRIER` by `.bbs-no-carrier`.

import { agentLines } from "../agent-lines.ts";
import { Cmd } from "../shell.tsx";

export function Goodbye({ onRedial }: { onRedial: () => void }) {
  return (
    <div className="bbs-message bbs-goodbye" data-bbs-goodbye="">
      <p className="bbs-no-carrier">NO CARRIER</p>
      <p>
        <span className="bbs-gold">TELL YOUR AGENT: </span>
        {agentLines.home()}
      </p>
      <p>
        <Cmd k="R" label="REDIAL" onRun={onRedial} />
      </p>
    </div>
  );
}
