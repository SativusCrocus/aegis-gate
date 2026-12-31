import { useRef, useState } from "react";
import { FLEET } from "@/lib/aegis/model";
import { Mark } from "./mark";

export function Briefing({
  onAdmit,
  onWalk,
  onFlow,
}: {
  onAdmit: () => void;
  onWalk: () => void;
  onFlow: () => void;
}) {
  const player = useRef<HTMLDialogElement>(null);
  const [movie, setMovie] = useState("");
  function open(name: string) {
    setMovie(name);
    player.current?.showModal();
  }
  return (
    <main className="home">
      <section className="lead">
        <div>
          <div className="eyebrow">
            <i /> Desktop update security
          </div>
          <h1>
            Review the update
            <br />
            <em>before it runs.</em>
          </h1>
          <p>
            Compare AI desktop builds, inspect policy findings and verify signed
            receipts before a release reaches your fleet.
          </p>
          <div className="actions">
            <button className="primary" onClick={onAdmit}>
              Open admission desk <span>↗</span>
            </button>
            <button className="secondary" onClick={() => open("walkthrough")}>
              <b>▷</b> Watch walkthrough
            </button>
          </div>
          <div className="note">
            Local Rust CLI <span>·</span> Browser verification <span>·</span> No
            receipt uploads
          </div>
        </div>
        <div className="artboard">
          <div className="image">
            <img
              src="seal.jpg"
              alt="A copper seal surrounded by sheets of ivory paper"
            />
          </div>
          <div className="ticket">
            <div>
              <Mark />
              <span>Sample receipt</span>
              <strong>DENY</strong>
            </div>
            <h2>Umber Finch</h2>
            <p>19.28494.0 &nbsp; → &nbsp; 19.28495.1</p>
            <div className="stamp">
              <span>6 findings</span>
              <span>Risk 100 / 100</span>
            </div>
          </div>
          <button className="filmBtn" onClick={() => open("launch")}>
            <span>▶</span> Launch film &nbsp;·&nbsp; 00:52
          </button>
        </div>
      </section>
      <section className="rail">
        <div className="railHead">
          <div className="eyebrow">Release workflow</div>
          <button onClick={onFlow}>Explore architecture &nbsp; ↗</button>
        </div>
        <ol>
          {["Inspect", "Compare", "Evaluate", "Sign", "Verify"].map((t, i) => (
            <li key={t}>
              <span>0{i + 1}</span>
              {t}
            </li>
          ))}
        </ol>
      </section>
      <section className="resources">
        <h2>From evidence to rollout</h2>
        <div className="tiles">
          {[
            [
              "Inspect locally",
              "Use the CLI to read ASAR archives, Electron fuses and native modules without launching the candidate.",
            ],
            [
              "Check the decision",
              "Open a sample or import a receipt. Review what changed, which policy rules fired and which findings were waived.",
            ],
            [
              "Verify the signers",
              "Check Ed25519 signatures against trusted public keys. A valid signature can also cover a denial.",
            ],
          ].map(([title, text]) => (
            <article key={title}>
              <h3>{title}</h3>
              <p>{text}</p>
            </article>
          ))}
        </div>
        <button className="primary" onClick={onWalk}>
          Start guided tour &nbsp; →
        </button>
        <h2>Desktop targets</h2>
        <div className="targets">
          {FLEET.map((c) => (
            <span key={c.id} title={c.id}>
              {c.name}
            </span>
          ))}
        </div>
        <p>
          Validate profiles on test devices before applying them to your fleet.
        </p>
      </section>
      <footer>
        <span>Aegis Gate · v1.0</span>
        <a href="https://github.com/SativusCrocus/aegis-gate#readme">
          Integration guide ↗
        </a>
        <a href="https://github.com/SativusCrocus/aegis-gate/blob/main/SECURITY.md">
          Security ↗
        </a>
      </footer>
      <dialog ref={player} className="player" onClose={() => setMovie("")}>
        <div>
          <strong>
            {movie === "launch" ? "Product film" : "Console walkthrough"}
          </strong>
          <button
            aria-label="Close video"
            onClick={() => player.current?.close()}
          >
            Close ×
          </button>
        </div>
        {movie && (
          <video
            controls
            playsInline
            autoPlay
            src={"media/" + movie + ".mp4"}
          />
        )}
      </dialog>
    </main>
  );
}
