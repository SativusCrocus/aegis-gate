import { useEffect, useState } from "react";
import { PIPELINE } from "@/lib/aegis/model";

export function Corridor() {
  const [current, setCurrent] = useState(0);
  const [paused, setPaused] = useState(
    () => window.matchMedia("(prefers-reduced-motion: reduce)").matches,
  );
  const selected = PIPELINE[current];
  useEffect(() => {
    if (paused) return;
    const timer = setInterval(
      () => setCurrent((i) => (i + 1) % PIPELINE.length),
      3300,
    );
    return () => clearInterval(timer);
  }, [paused]);
  return (
    <main className="corridor home">
      <div className="eyebrow">Architecture · Rust workspace</div>
      <div className="railHead">
        <h1>From build to decision</h1>
        <button className="secondary" onClick={() => setPaused(!paused)}>
          {paused ? "Resume animation" : "Pause animation"}
        </button>
      </div>
      <p>
        Follow the inspection, then explore optional signing, audit and fleet
        controls. Select any stage to pause.
      </p>
      <ol className="map">
        {PIPELINE.map((s, i) => (
          <li key={s.id} className="station">
            <button
              aria-pressed={current === i}
              onClick={() => {
                setCurrent(i);
                setPaused(true);
              }}
            >
              <small>{s.index}</small>
              <strong>{s.title}</strong>
              <span>{s.crate}</span>
            </button>
          </li>
        ))}
      </ol>
      <article>
        <div className="eyebrow">
          {selected.index} / 09 · {selected.crate}
        </div>
        <h2>{selected.title}</h2>
        <p>{selected.detail}</p>
      </article>
    </main>
  );
}
