"use client";

import dynamic from "next/dynamic";

/** Sigma needs WebGL, which only exists in the browser: never render the graph on the server. */
export const GraphClient = dynamic(() => import("@/components/GraphView").then((m) => m.GraphView), {
  ssr: false,
  loading: () => <p className="text-ink-2">Starting the WebGL renderer…</p>,
});
