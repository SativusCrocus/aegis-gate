import { useEffect, useState } from "react";
import { Attest } from "@/components/aegis/attest";
import { Briefing } from "@/components/aegis/briefing";
import { Controls } from "@/components/aegis/controls";
import { Corridor } from "@/components/aegis/flow";
import { Gate } from "@/components/aegis/gate";
import { Mark } from "@/components/aegis/mark";
import {
  TOUR,
  scenarioById,
  type ControlTab,
  type ViewId,
} from "@/lib/aegis/model";

const NAV: { id: ViewId; label: string }[] = [
  { id: "brief", label: "Overview" },
  { id: "gate", label: "Admission" },
  { id: "flow", label: "Architecture" },
  { id: "attest", label: "Attest" },
  { id: "controls", label: "Controls" },
];

export function AegisApp() {
  const route = () =>
    NAV.find((item) => location.hash === "#" + item.id)?.id || "brief";
  const [view, setView] = useState<ViewId>(route);
  const [loaded, setLoaded] = useState<{
    name: string;
    receipt: import("@/lib/aegis/model").Receipt;
    raw: string;
  } | null>(null);
  useEffect(() => {
    const change = () => {
      setView(route());
      setTour(null);
      setPlaying(false);
      window.scrollTo(0, 0);
    };
    window.addEventListener("hashchange", change);
    return () => window.removeEventListener("hashchange", change);
  }, []);
  const [scenarioId, setScenarioId] = useState("umber");
  const [control, setControl] = useState<ControlTab>("policy");
  const [tour, setTour] = useState<number | null>(null);
  const [playing, setPlaying] = useState(false);
  const [rehearseKey, setRehearseKey] = useState(0);

  const dark = view === "gate" || view === "attest" || view === "controls";
  const step = tour === null ? null : TOUR[tour];

  function go(next: ViewId) {
    setPlaying(false);
    setTour(null);
    setView(next);
    location.hash = next;
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  function applyStep(index: number) {
    const item = TOUR[index];
    setTour(index);
    setView(item.view);
    history.replaceState(null, "", "#" + item.view);
    if (item.scenario) {
      setScenarioId(item.scenario);
      setLoaded(null);
    }
    if (item.control) setControl(item.control);
    if (item.rehearse) setRehearseKey((value) => value + 1);
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  useEffect(() => {
    if (!playing || tour === null) return;
    const timer = window.setTimeout(() => {
      const next = tour + 1;
      if (next >= TOUR.length) {
        setPlaying(false);
        return;
      }
      applyStep(next);
    }, 7600);
    return () => window.clearTimeout(timer);
  }, [playing, tour]);

  return (
    <div
      className={`min-h-screen ${dark ? "bg-ink text-bone" : "bg-bone text-ink"}`}
    >
      <header
        className={`sticky top-0 z-30 border-b backdrop-blur ${
          dark ? "border-line-ink bg-ink/90" : "border-line bg-bone/90"
        }`}
      >
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-3 px-4 py-3 md:px-8">
          <button
            type="button"
            onClick={() => go("brief")}
            className="brand flex items-center gap-3 text-left"
          >
            <Mark />
            <span>
              <span className="block font-serif text-2xl leading-none">
                Aegis Gate
              </span>
              <span
                className={`block text-xs ${dark ? "text-haze" : "text-mist"}`}
              >
                Release security
              </span>
            </span>
          </button>
          <nav
            className="flex max-w-full gap-1 overflow-x-auto"
            aria-label="Primary"
          >
            {NAV.map((item) => {
              const on = view === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  aria-current={on ? "page" : undefined}
                  onClick={() => go(item.id)}
                  className={`min-h-11 shrink-0 rounded-full px-3 text-sm ${
                    on
                      ? dark
                        ? "bg-bone text-ink"
                        : "bg-ink text-bone"
                      : dark
                        ? "text-haze"
                        : "text-mist"
                  }`}
                >
                  {item.label}
                </button>
              );
            })}
          </nav>
          <a href="https://github.com/SativusCrocus/aegis-gate">GitHub ↗</a>
        </div>
      </header>

      {view === "brief" ? (
        <Briefing
          onFlow={() => go("flow")}
          onAdmit={() => {
            setLoaded(null);
            setScenarioId("umber");
            setRehearseKey((value) => value + 1);
            go("gate");
          }}
          onWalk={() => {
            setPlaying(true);
            applyStep(0);
          }}
        />
      ) : null}
      {view === "flow" ? <Corridor /> : null}
      {view === "gate" ? (
        <Gate
          loaded={loaded}
          onLoad={setLoaded}
          scenarioId={scenarioId}
          onScenario={(id) => {
            setLoaded(null);
            setScenarioId(id);
          }}
          rehearseKey={rehearseKey}
        />
      ) : null}
      {view === "attest" ? (
        <Attest
          initial={loaded?.raw || ""}
          receipt={scenarioById(scenarioId).receipt}
        />
      ) : null}
      {view === "controls" ? (
        <Controls tab={control} onTab={setControl} />
      ) : null}

      {step ? <div style={{ height: 265 }} /> : null}
      {step ? (
        <div className="fixed inset-x-3 bottom-3 z-40 md:inset-x-auto md:right-6 md:bottom-6 md:w-96">
          <div className="rounded-card border border-line bg-foam p-4 text-ink shadow-lg">
            <p className="font-mono text-xs tracking-widest text-copper uppercase">
              Walk {tour! + 1} of {TOUR.length}
            </p>
            <h2 className="mt-1 font-serif text-2xl">{step.title}</h2>
            <p className="mt-1 text-sm leading-relaxed text-mist">
              {step.body}
            </p>
            <div className="mt-3 flex flex-wrap gap-2">
              <button
                type="button"
                className="min-h-11 rounded-full bg-ink px-4 text-sm text-bone"
                onClick={() => {
                  if (tour === null) return;
                  if (tour + 1 >= TOUR.length) {
                    setPlaying(false);
                    setTour(null);
                    return;
                  }
                  applyStep(tour + 1);
                }}
              >
                {tour === TOUR.length - 1 ? "Close" : "Next station"}
              </button>
              <button
                type="button"
                className="min-h-11 rounded-full border border-line px-4 text-sm"
                onClick={() => setPlaying((value) => !value)}
              >
                {playing ? "Pause" : "Play"}
              </button>
              <button
                type="button"
                className="min-h-11 rounded-full px-3 text-sm text-mist"
                onClick={() => {
                  setPlaying(false);
                  setTour(null);
                }}
              >
                Exit
              </button>
            </div>
          </div>
        </div>
      ) : null}
    </div>
  );
}
