import { redirect } from "next/navigation";
import { Shell } from "@/components/Shell";
import { currentUser, oidcConfig } from "@/lib/session";

export const dynamic = "force-dynamic";

export default async function AppLayout({ children }: { children: React.ReactNode }) {
  const user = await currentUser();
  if (!user) redirect("/login");
  return (
    <Shell me={{ name: user.name, roles: user.roles, auth_mode: oidcConfig().mode }}>{children}</Shell>
  );
}
