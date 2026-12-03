import { useEffect, useState } from "react";

interface VersionInfo {
  version: string;
  commit: string;
  buildDate: string;
}

type State =
  | { status: "loading" }
  | { status: "ok"; info: VersionInfo }
  | { status: "error"; message: string };

function isVersionInfo(v: unknown): v is VersionInfo {
  if (typeof v !== "object" || v === null) return false;
  const o = v as Record<string, unknown>;
  return (
    typeof o.version === "string" &&
    typeof o.commit === "string" &&
    typeof o.buildDate === "string"
  );
}

export default function App() {
  const [state, setState] = useState<State>({ status: "loading" });

  useEffect(() => {
    const ctrl = new AbortController();
    (async () => {
      try {
        const res = await fetch("/api/v1/version", { signal: ctrl.signal });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const body: unknown = await res.json();
        if (!isVersionInfo(body)) throw new Error("unexpected response shape");
        setState({ status: "ok", info: body });
      } catch (e) {
        if (ctrl.signal.aborted) return;
        setState({
          status: "error",
          message: e instanceof Error ? e.message : String(e),
        });
      }
    })();
    return () => ctrl.abort();
  }, []);

  return (
    <main style={{ fontFamily: "system-ui, sans-serif", padding: "2rem" }}>
      <h1>Gatelo</h1>
      {state.status === "loading" && <p>Loading version…</p>}
      {state.status === "error" && (
        <p role="alert">Failed to load version: {state.message}</p>
      )}
      {state.status === "ok" && (
        <dl>
          <dt>Version</dt>
          <dd>{state.info.version}</dd>
          <dt>Commit</dt>
          <dd>{state.info.commit}</dd>
          <dt>Build date</dt>
          <dd>{state.info.buildDate}</dd>
        </dl>
      )}
    </main>
  );
}
