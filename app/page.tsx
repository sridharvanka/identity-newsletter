import Dashboard from "./dashboard";
import { listImprovements, listVulnerabilities } from "@/lib/store";

export const dynamic = "force-dynamic";

export default async function Home() {
  const [vulnerabilities, improvements] = await Promise.all([listVulnerabilities(), listImprovements()]);
  return <Dashboard initialRows={vulnerabilities} initialImprovements={improvements} />;
}
