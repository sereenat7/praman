import { GraphClient } from "@/components/GraphClient";
import { PageTitle } from "@/components/StatCard";

export default function GraphPage() {
  return (
    <>
      <PageTitle title="Attack Surface Graph" sub="Assets, APIs, technologies, vendors and CVEs from Neo4j, rendered with WebGL. Click a node for its evidence." />
      <GraphClient />
    </>
  );
}
